"""Hash-chained proof ledger for coding-agent work.

Local-first, deterministic, no network calls. A receipt records what
changed, what evidence was checked, what was not verified, and who
approved it. Each receipt hashes the previous one, so rewriting
history breaks verification.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

LEDGER_DIR = ".agent-receipts"
LEDGER_FILE = "receipts.jsonl"
GENESIS = "0" * 64

_SECRET_PATTERNS = [
    # The compound-key patterns below open with a token-start
    # lookbehind: unanchored, "[A-Za-z0-9_-]*password..." retried
    # at every offset of a long token and a 4,000-character
    # base64 blob in a title took seconds to redact (and to
    # re-redact on every verify). A match that starts mid-token
    # is also found from the token start, so nothing is lost.
    # key=value / key: value where the key names a secret, including
    # compound keys such as aws_secret_access_key or client_secret.
    re.compile(r"(?i)(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,64}(?:api[_-]?key|access[_-]?key|"
               r"private[_-]?key|secret|token|password|passwd|pwd|"
               # passphrase/passcode/totp and recovery codes
               # are the same credential under another name:
               # every one leaked verbatim, quoted or not.
               r"passphrase|passcode|totp|recovery[_-]?(?:code|key)|"
               r"backup[_-]?key|"
               # A bare SAMLResponse= paste is a signed
               # assertion; only the URL-query spelling was
               # read, so the form field leaked whole.
               r"backup[_-]?code|assertion|saml[_-]?response|sshpass)"
               # "secretary:", "tokenism:" and
               # "passwordless:" are prose words that
               # contain a keyword, not key names.
               r"(?!(?:ary|ariat|ism|less|ship|ised|ized|"
               r"ising|izing)\b)"
               r"[A-Za-z0-9_-]{0,64}\s*[:=]\s*(?!=)\S+"),
    # db_pass=, bind_pw=, user_pw=: the short suffix forms
    # every config file uses, past a pattern that only knew
    # the long names.
    re.compile(r"(?i)(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,64}[_-](?:pass|pw)\s*[:=]\s*(?!=)\S+"),
    # CamelCase key names leaked beside their snake_case
    # twins: primaryKey=, instrumentationKey= (Azure's
    # spelling) and adminPass= carried the same credential
    # as primary_key= and admin_pass=. The capital K/P is
    # the segment boundary, so monkey=, compass= and
    # Keynote= stay prose; the all-lowercase spellings of
    # the named keys are the same names typed flat.
    re.compile(r"(?i)(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,64}"
               r"(?:(?-i:(?:Key|Pass)(?![a-z]))"
               r"|instrumentationkey|primarykey|secondarykey"
               r"|(?:admin|user|db|database|master|root)pass)"
               r"[A-Za-z0-9]{0,64}\s*[:=]\s*(?!=)\S+"),
    re.compile(r"\b(sk|ghp|gho|ghu|ghs|ghr|xox[baprs])[-_][A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}\b"),
    # Provider tokens whose prefix is the only label they carry:
    # DigitalOcean OAuth/refresh tokens (doo_v1_/dor_v1_)
    # leaked beside the dop_v1_ personal access token.
    # a bare GitLab/npm/Hugging Face/PyPI token pasted into a
    # summary has no key name for the pattern above to match.
    re.compile(r"\b(?:glpat-|npm_|hf_|pypi-|dop_v1_|doo_v1_|dor_v1_|shpat_|whsec_|xapp-|"
               r"rk_(?:live|test)_)[A-Za-z0-9_\-]{8,}\b"),
    # Google access tokens, Docker Hub PATs, Telegram bot
    # tokens, Twilio API keys and Facebook access tokens:
    # each is a bare credential with a recognisable shape
    # and no label for the key patterns to match.
    re.compile(r"\bya29\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    re.compile(r"\bSK[0-9a-f]{32}\b"),
    re.compile(r"\bEAA[A-Za-z0-9]{20,}\b"),
    # Credential keys the compound pattern does not name:
    # auth=, credential=, signing_key= and otp= all leaked
    # verbatim. Whole key names only, so author= stays prose.
    # The npmrc legacy _auth= is the same basic-auth
    # credential as auth=; the leading underscore hid it
    # from the word boundary.
    re.compile(r"(?i)(?:\b|(?<=_))(?:auth|cred|credentials?|recovery[_-]?key|backup[_-]?key|signing[_-]?key|(?:ssh|gpg|pgp|rsa|tls|ssl|cert|certificate|ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_-]?host|host|bitlocker|filevault|master|encryption|decryption|deploy|licen[cs]e|product|serial|subscription|registration|activation|app|application|client|server|shared|preshared|consumer|account|vault|kms|root|jwt|webhook|keystore|truststore|wallet|database|db|data)[_-]?key|"
               r"encryption[_-]?key|decryption[_-]?key|"
               r"master[_-]?key|otp|session[_-]?key|cookie|"
               # Azure AccountKey/SharedAccessSignature, a
               # bare signature/sig/jwt and consumer/HMAC keys
               # are the same credential under those names.
               r"account[_-]?key|shared[_-]?access[_-]?"
               r"(?:key|signature)|signature|sig|jwt|"
               r"consumer[_-]?key|hmac(?:[_-]?key)?|"
               r"salt|csrf|xsrf|ticket|bearer|pass|"
               # WireGuard/app/deploy/licence keys, a Wi-Fi
               # PSK, the PKCE verifier, a remember-me
               # cookie and a webhook/magic-link URL are
               # credentials under those names; sort_key,
               # primary_key and cache_key stay prose.
               r"preshared[_-]?key|pre[_-]?shared[_-]?key|"
               r"shared[_-]?key|client[_-]?key|app[_-]?key|"
               r"application[_-]?key|licen[cs]e[_-]?key|"
               r"activation[_-]?key|deploy[_-]?key|"
               r"ssh[_-]?key|auth[_-]?key|server[_-]?key|"
               r"psk|wpa[_-]?psk|code[_-]?verifier|"
               r"remember[_-]?me|webhook[_-]?url|"
               r"magic[_-]?link|"
               # Product/serial/subscription keys, the
               # access/door/alarm/unlock/reset codes and a
               # kubeconfig client-key-data are credentials
               # under those names; sort_key and promo_code
               # stay prose.
               r"product[_-]?key|serial[_-]?key|"
               r"subscription[_-]?key|registration[_-]?key|"
               r"access[_-]?code|door[_-]?code|alarm[_-]?code|"
               r"unlock[_-]?code|reset[_-]?code|"
               r"confirmation[_-]?code|activation[_-]?code|"
               r"licen[cs]e[_-]?code|invite[_-]?code|"
               r"wallet[_-]?seed|otp[_-]?seed|mfa[_-]?seed|"
               r"client[_-]?key[_-]?data|"
               # Java keystore passwords and a service
               # account key are credentials under those
               # names; sort_key stays prose.
               r"dockerconfigjson|tls\.key|"
               r"id_(?:rsa|dsa|ecdsa|ed25519)|"
               r"storepass|keypass|keystore[_-]?password|"
               r"truststore[_-]?password|"
               r"service[_-]?account[_-]?key|"
               # The key that signs or decrypts under its
               # own name: gpg_key=, pgp_key=, rsa_key=,
               # tls_key=, ssl_key= and cert_key= /
               # certificate_key= leaked whole beside the
               # redacted ssh_key=; public_key, sort_key
               # and cache_key stay prose.
               r"(?:gpg|pgp|rsa|tls|ssl|cert|certificate|"
               r"ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_-]?host|host|bitlocker|filevault)"
               r"[_-]?key|"
               # The algorithm/protocol key under its own
               # name: ecdsa_key=, ed25519_key=, aes_key=,
               # kerberos_key=, wireguard_key=, saml_key=
               # and ssh_host_key= leaked whole beside the
               # redacted rsa_key=/ssh_key=; public_key,
               # sort_key and cache_key stay prose.
               # The key that unlocks the store under its
               # own name: vault_key=, kms_key=, root_key=,
               # jwt_key=, webhook_key=, cookie_key=,
               # keystore_key=, truststore_key=,
               # wallet_key=, database_key=/db_key= and
               # data_key= leaked whole beside the
               # redacted master_key=/session_key=;
               # primary_key, foreign_key and row_key
               # stay prose.
               r"(?:vault|kms|root|jwt|webhook|cookie|"
               r"keystore|truststore|wallet|database|db|"
               r"data)[_-]?key)"
               # (?!=): a comparison's second equals is
               # not the value (see the fold in redact()).
               r"\s*[:=]\s*(?!=)\S+"),
    # A seed/recovery/backup phrase is several words: the
    # key=value shape took only the first and left the rest
    # of the phrase that empties the wallet.
    re.compile(r"(?i)\b(?:seed[_ -]?phrase|recovery[_ -]?phrase|"
               r"backup[_ -]?phrase|mnemonic)"
               r"\s*[:=]\s*[^\r\n]+"),
    # A card PIN/CVV and the one-time codes are credentials
    # with short names: pin=, cvv=, security_code=,
    # verification_code=, 2fa_code= and auth_code= all
    # leaked verbatim. Whole keys (and _pin/_cvv suffixes)
    # only, so spinning= and pin-the-version stay prose.
    re.compile(r"(?i)\bpw\s*[:=]\s*\S+"),
    re.compile(r"(?i)\b(?:pin|cvv2?|cvc|card[_-]?pin|"
               r"pin[_-]?code|otp[_-]?code|"
               r"security[_-]?code|verification[_-]?code|"
               r"one[_-]?time[_-]?(?:code|password)|"
               r"auth[_-]?code|2fa[_-]?code|mfa[_-]?code|"
               r"login[_-]?code)\s*[:=]\s*\S+"),
    re.compile(r"(?i)(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,64}[_-](?:pin|cvv|cvc)"
               r"\s*[:=]\s*\S+"),
    # Webhook URLs are credentials in path form: anyone holding
    # the URL can post as the integration.
    # Slack workflow/trigger webhook URLs carry the same
    # posting credential as the /services/ form, and a Teams
    # incoming-webhook URL is a credential in path form too.
    # The http and protocol-relative spellings are the same
    # posting credential: only https was read, so an
    # http:// Discord/Slack/Telegram/Teams webhook leaked
    # whole beside its https twin. Case, a trailing-dot
    # host, an explicit port, a bare host with no scheme,
    # userinfo in front of the host, the office365 and
    # slack-gov hosts are the same credential again: an
    # HTTPS://DISCORD.COM/API/WEBHOOKS/... URL, a
    # hooks.slack.com:443/... URL, a schemeless
    # discord.com/api/webhooks/... paste and an
    # outlook.office365.com webhook all leaked whole, and
    # userinfo redaction left the webhook path behind it.
    # The optional userinfo is length-bounded: unbounded,
    # it rescanned to the end of the token at every word
    # boundary when no "@" followed, and a 20,000-char
    # "a=a=a=..." summary took seconds per pattern.
    re.compile(r"(?i)\b(?:https?:)?(?://)?(?:[^/@\s]{1,128}@)?"
               r"hooks\.slack(?:-gov)?\.com\.?(?::\d+)?/\S+"),
    # The canary/ptb Discord hosts and the versioned
    # /api/v10/webhooks/ path are the same posting
    # credential, and a Telegram bot API URL carries the
    # bot token behind "bot", where the bare-token
    # pattern's word boundary cannot see it.
    re.compile(r"(?i)\b(?:https?:)?(?://)?(?:[^/@\s]{1,128}@)?"
               r"(?:[a-z]+\.)?(?:discord\.com|discordapp\.com)"
               r"\.?(?::\d+)?/api/(?:v\d+/)?webhooks/\S+"),
    re.compile(r"(?i)\b(?:https?:)?(?://)?(?:[^/@\s]{1,128}@)?"
               r"api\.telegram\.org\.?(?::\d+)?/bot\S+"),
    re.compile(r"(?i)\b(?:https?:)?(?://)?(?:[^/@\s]{1,128}@)?"
               r"[A-Za-z0-9.-]{0,128}\.webhook\.office(?:365)?\.com"
               r"\.?(?::\d+)?/\S+"),
    re.compile(r"(?i)\b(?:https?:)?(?://)?(?:[^/@\s]{1,128}@)?"
               r"outlook\.office(?:365)?\.com\.?(?::\d+)?"
               r"/webhook/\S+"),
    # AKIA is the long-lived AWS key id; ASIA (temporary),
    # ABIA and ACCA are the same shape and leaked.
    re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    # A bare Google OAuth refresh token has no label either.
    re.compile(r"\b1//0[A-Za-z0-9_-]{10,}"),
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bdapi[0-9a-f]{16,}\b"),
    re.compile(r"\bxoxe(?:\.[A-Za-z0-9-]+)+\b"),
    # JSON web tokens: three base64url parts, header starts with eyJ.
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@"
               r"[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b"),
    # An age secret key, a Vault token and a password hash
    # are bare credentials with recognisable shapes and no
    # label for the key patterns to match.
    # Google OAuth client secrets, Groq/xAI/Resend/
    # Supabase/Square/Brevo/Replicate/Perplexity keys:
    # bare credentials whose prefix is the only label.
    re.compile(r"\b(?:GOCSPX-|gsk_|xai-|sbp_|sq0atp-|"
               r"sq0csp-|xkeysib-|pplx-)[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\b(?:re_|r8_)[A-Za-z0-9]{20,}\b"),
    # Bech32 secret keys are bare credentials too: a
    # lowercase age identity, an age plugin identity
    # (AGE-PLUGIN-YUBIKEY-1...) and a Nostr nsec /
    # encrypted ncryptsec leaked whole beside the
    # uppercase age form. The public twins (age1...
    # recipient, npub1...) are meant to be shared and
    # stay readable.
    re.compile(r"(?i)\bAGE-SECRET-KEY-1[0-9A-Z]{50,}\b"),
    re.compile(r"(?i)\bAGE-PLUGIN-[A-Z0-9]+-1"
               r"[0-9A-Z]{40,}\b"),
    re.compile(r"(?i)\bnsec1"
               r"[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}\b"),
    re.compile(r"(?i)\bncryptsec1"
               r"[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{50,}\b"),
    re.compile(r"\bhv[sb]\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}\b"),
    re.compile(r"\$argon2(?:id|i|d)\$[^\s]+"),
    # The crypt(3) hashes beside bcrypt/argon2: a bare
    # $6$/$5$/$1$ shadow entry or a $y$ yescrypt hash
    # leaked whole, crackable offline at leisure.
    re.compile(r"\$[156]\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}"
               r"\$[./A-Za-z0-9]{20,}"),
    re.compile(r"\$y\$[^$\s]+\$[^$\s]+\$[./A-Za-z0-9]{20,}"),
    # Current provider prefixes whose prefix is the only
    # label: Supabase sb_secret_ (sb_publishable_ stays),
    # PostHog phx_, Linear, Notion, Contentful, Tavily,
    # LangSmith, Pinecone, Grafana, New Relic, Atlassian,
    # Shopify's other token kinds, GitLab's newer token
    # kinds, Fireworks, RunPod, Sentry and Stytch all
    # leaked bare beside sk-/ghp_.
    re.compile(r"\b(?:sb_secret_|phx_|lin_(?:api|oauth)_|ntn_|"
               r"lsv2_(?:pt|sk)_|pcsk_|glsa_|shp(?:ca|pa|ss)_|"
               r"gldt-|glrt-|glsoat-|glagent-|glcbt-|gloas-|"
               r"glft-|glimt-|fw_|rpa_|"
               r"sntrys_|CFPAT-|tvly-|NRAK-)"
               r"[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bsecret_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bsecret-token-(?:test|live)-"
               r"[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bATATT3x[A-Za-z0-9_\-]{10,}(?:=[A-Za-z0-9]+)?"),
    # More bare provider tokens whose prefix is the only
    # label: Netlify, Cloudflare, Heroku, Bitbucket,
    # Tailscale, Render, PlanetScale, Doppler and Together
    # all leaked whole beside the prefixes above. A
    # publishable key (pk_live_) stays, like sb_publishable_.
    re.compile(r"\b(?:nfp_|cf(?:ut|at)_|HRKU-|ATCTT3x|"
               r"tskey-(?:api|auth|client|scim)-|rnd_|"
               r"pscale_(?:tkn|pw|oauth)_|"
               r"tgp_v1_)[A-Za-z0-9_\-]{8,}\b"),
    # The other kinds in those families leaked beside the
    # ones above: a Tailscale OAuth client secret
    # (tskey-client-), a Doppler service-account token
    # (dp.sa.), GitLab's CI/feed/incoming-mail tokens and
    # a PlanetScale/Linear OAuth token. A 1Password
    # service-account token is a JWT behind an ops_
    # prefix, which hid the eyJ header from the JWT
    # pattern's word boundary and leaked whole.
    re.compile(r"\bdp\.(?:(?:pt|ct|scim|sa|audit)\.|"
               r"st\.[A-Za-z0-9_\-]+\.)"
               r"[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bops_eyJ[A-Za-z0-9_\-]{8,}"
               r"(?:\.[A-Za-z0-9_\-]{8,}){2}\b"),
    # Bare tokens from providers with no covered prefix at
    # all: Sourcegraph, Buildkite, Cerebras, E2B,
    # Browserbase, Typeform, dbt and Pulumi leaked whole.
    re.compile(r"\b(?:sgp_|bkua_|csk-|e2b_|bb_(?:live|test)_|"
               r"tfp_|dbtc_|pul-)[A-Za-z0-9_\-]{8,}\b"),
    # Payment-provider secret keys beside Stripe's sk_:
    # Flutterwave, Mercado Pago, Xendit and Midtrans.
    # Their public/client twins (FLWPUBK-, xnd_public_,
    # SB-Mid-client-) stay, like pk_live_.
    re.compile(r"\bFLWSECK(?:_TEST)?-[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bAPP_USR-\d+-\d+-[A-Za-z0-9]{16,}-\d+\b"),
    re.compile(r"\bxnd_(?:development|production)_"
               r"[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bSB-Mid-server-[A-Za-z0-9_\-]{8,}\b"),
    # Fixed-shape tokens: a Terraform Cloud token, a
    # HubSpot private-app token, an Asana personal token,
    # a Salesforce session id, a Ghost admin key, an
    # UptimeRobot key, a ClickUp token (pk_ plus digits,
    # so pk_live_ publishable keys stay), an Intercom
    # token (base64 "tok:" header), a Sanity token (sk
    # with no separator), an old Airtable key (key plus
    # fourteen mixed characters, so "keyboard" stays), a
    # Modal token id/secret pair and a Twitch OAuth token
    # all leaked bare.
    re.compile(r"\b[A-Za-z0-9]{10,}\.atlasv1\."
               r"[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bpat-(?:na1|eu1|ap1)-[0-9a-f]{8}-[0-9a-f]{4}-"
               r"[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
    re.compile(r"\b1/\d{10,}:[0-9a-f]{32}\b"),
    re.compile(r"\b00[A-Za-z0-9]{13}![A-Za-z0-9._\-]{20,}\b"),
    re.compile(r"\b[0-9a-f]{26}:[0-9a-f]{64}\b"),
    re.compile(r"\bu\d{6,}-[0-9a-f]{32}\b"),
    re.compile(r"\bpk_\d{6,}[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bdG9rO[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bsk[A-Za-z0-9]{50,}\b"),
    re.compile(r"\bkey(?=[A-Za-z0-9]{14}\b)"
               r"(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])"
               r"(?=[A-Za-z0-9]*[a-z])[A-Za-z0-9]{14}\b"),
    re.compile(r"\b(?:ak|as)-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\boauth:[a-z0-9]{25,}\b"),
    # More bare tokens whose prefix is the only label:
    # Trigger.dev, Inngest signing keys, Paddle API keys,
    # Apify, Kaggle, Weights & Biases, Sonar, CircleCI,
    # RubyGems, PubNub's secret key (pub-c-/sub-c- stay),
    # Matrix access tokens, Figma, Jina, GitBook, Telnyx
    # and Statsig server secrets all leaked whole, as did
    # an Ansible Vault header.
    re.compile(r"\b(?:tr_(?:prod|dev)_|signkey-(?:prod|test)-|"
               r"pdl_(?:live|sdbx)_apikey_|apify_api_|KGAT_|"
               r"wandb_v1_|CCIPAT_|figd_|jina_|gb_api_|syt_)"
               r"[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bsq[apu]_[0-9a-f]{40}\b"),
    re.compile(r"\brubygems[0-9a-f]{32,}\b"),
    re.compile(r"\bsec-c-[0-9a-f-]{20,}\b"),
    re.compile(r"\bKEY(?=[A-Za-z0-9]{32,}\b)"
               r"(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])"
               r"[A-Za-z0-9]{32,}\b"),
    re.compile(r"\bsecret-[A-Za-z0-9]{20,}\b"),
    # More bare tokens whose prefix is the only label:
    # Vercel AI Gateway (vck_), a Neon database password
    # (npg_), Daytona (dtn_), Voyage AI (pa-), a PayPal
    # access token (A21AA...), a Dropbox token (sl....),
    # a legacy LangSmith key (ls__), an Infisical service
    # token (st.<id>.<secret>), a LaunchDarkly API token
    # (api-<uuid>) and a Figma OAuth token (figu_) all
    # leaked whole. A Langfuse/PostHog public key
    # (pk-lf-/phc_) and a Twilio account SID (AC...) are
    # identifiers meant to be published and stay.
    re.compile(r"\b(?:vck_|npg_|dtn_|figu_|ls__)"
               r"[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bpa-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bA21AA[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bsl\.[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bst\.[A-Za-z0-9_\-]{8,}\."
               r"[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bapi-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
               r"[0-9a-f]{4}-[0-9a-f]{12}\b"),
    # The vault header alone redacted and the hex
    # ciphertext body under it was written to the
    # ledger whole, line after line. The body is part
    # of the same blob: hex-only lines under the
    # header go with it, and the prose after stays.
    re.compile(r"\$ANSIBLE_VAULT;[0-9.]+;AES256"
               r"(?:;[A-Za-z0-9_\-]+)?"
               r"(?:\r?\n[ \t]*[0-9a-fA-F]{32,}[ \t]*"
               r"(?:\r?\n[ \t]*[0-9a-fA-F]{2,}[ \t]*)*)?"),
    # A SOPS encrypted value is the same ciphertext
    # paste in one line: ENC[AES256_GCM,data:...]
    # was written to the ledger whole.
    re.compile(r"\bENC\[AES256_GCM,data:[^\]]+\]"),
    # A Fly.io macaroon carries its scheme as the label:
    # "FlyV1 fm1_..." leaked both halves.
    re.compile(r"\bFlyV1\s+[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bf[mo]1_[A-Za-z0-9_\-]{20,}\b"),
    # A Discord bot token is three base64url parts like a
    # JWT but the header is a user id, not eyJ; the mfa.
    # form is the same credential under its own prefix.
    re.compile(r"\b[MN][A-Za-z0-9_\-]{23,}\.[A-Za-z0-9_\-]{6}"
               r"\.[A-Za-z0-9_\-]{27,}\b"),
    re.compile(r"\bmfa\.[A-Za-z0-9_\-]{60,}\b"),
    # Airtable, Mailgun, Mailchimp, LaunchDarkly and
    # Firecrawl shapes: distinctive enough with their
    # fixed lengths, so order ids stay readable.
    re.compile(r"\bpat[A-Za-z0-9]{14}\.[0-9a-f]{64}\b"),
    re.compile(r"\bkey-[0-9a-f]{32}\b"),
    re.compile(r"\b[0-9a-f]{32}-us\d{1,2}\b"),
    re.compile(r"\bsdk-[0-9a-f]{32,}\b"),
    re.compile(r"\bfc-[0-9a-f]{32}\b"),
    # An extended private key is the whole wallet tree.
    # WooCommerce consumer key/secret, a Mapbox secret
    # token (pk.eyJ is the public twin and stays), a
    # Roblox session cookie and the $apr1$/$7$ crypt
    # hashes beside $6$ all leaked bare.
    re.compile(r"\b(?:ck|cs)_[0-9a-f]{40}\b"),
    re.compile(r"\bsk\.eyJ[A-Za-z0-9_-]{8,}"
               r"(?:\.[A-Za-z0-9_-]{8,})?\b"),
    re.compile(r"_\|WARNING:-DO-NOT-SHARE-THIS[^\s]*"),
    re.compile(r"\$apr1\$[./A-Za-z0-9]{1,16}"
               r"\$[./A-Za-z0-9]{22}\b"),
    re.compile(r"\$7\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+"
               r"\$[./A-Za-z0-9]{20,}"),
    # The other extended-private-key prefixes are the same
    # wallet tree under another script type or coin: yprv /
    # zprv (nested and native SegWit), Yprv / Zprv (multisig),
    # tprv / uprv / vprv (testnet), Ltpv / Mtpv (Litecoin)
    # and dgpv (Dogecoin) all leaked whole beside xprv. The
    # public twins (xpub, zpub) are watch-only and stay.
    re.compile(r"\b(?:xprv|yprv|zprv|Yprv|Zprv|tprv|uprv|vprv"
               r"|Ltpv|Mtpv|dgpv)[1-9A-HJ-NP-Za-km-z]{50,}\b"),
    # A bare Bitcoin WIF key or Solana secret key has no
    # label and no prefix: both were written to the ledger
    # whole beside the xprv form. The shapes are distinctive
    # (51-52 base58 starting 5/K/L; 87-88 base58), unlike a
    # bare 64-hex Ethereum key, which is also a transaction
    # hash shape and is only redacted under its label.
    re.compile(r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b"),
    re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{87,88}\b"),
]
# The key=value shapes above, told apart from the bare-token
# shapes by the separator they require. The replacement
# below keeps the key name only for these: deciding from
# the matched text alone read an Atlassian token's trailing
# "=checksum" as a key=value assignment and kept the whole
# token as the "key", writing the credential to the ledger.
_KEY_VALUE_PATTERNS = frozenset(
    pat for pat in _SECRET_PATTERNS if r"\s*[:=]" in pat.pattern)
# Any scheme, not just http: a database or queue connection string
# (postgres://user:pass@host, redis://:pass@host) carries the same
# password and was written to the ledger in full.
# Userinfo with no password is still a credential when it is
# a token (https://TOKEN@host); the colon form only caught
# user:password. A bare username in a URL is not worth
# keeping against that.
_URL_CREDENTIALS = re.compile(
    r"(?<![A-Za-z0-9+.-])([a-z][a-z0-9+.-]*://)[^/@\s]+@", re.I)
# Sensitive query parameters, including the short-lived code in a
# sign-in callback URL. Fragment parameters count too: an OAuth
# implicit-flow callback carries #access_token=... after the
# hash, and a servlet session rides as ;jsessionid=... in the
# path. Both walked past a pattern that only knew ? and &.
_URL_QUERY_SECRET = re.compile(
    r"(?i)([?&#;](?:code|access_token|refresh_token|id_token|api_key|"
    r"api-key|apikey|auth|key|client_secret|private_key|"
    r"token|secret|password|sig|signature|x-amz-signature|"
    r"refresh|authtoken|auth_token|access-token|refresh-token|"
    r"x-goog-signature|jsessionid|sessionid|"
    r"x-amz-credential|x-amz-security-token|"
    # ?pass=, ?bearer=, ?csrf= and friends publish the
    # same credential as ?password= did.
    r"pass|bearer|csrf|xsrf|sid|session_cookie|auth_cookie|"
    r"ticket|hmac|salt|samlresponse|oauth_verifier|"
    r"appkey|consumerkey|dbpass|sharedaccesssignature|"
    r"policy)=)[^&#;\s]+")
# The whole header value, whatever the scheme: ApiKey, SSWS and
# Hawk headers carried their credential past a pattern that
# only knew Basic/Bearer/Token/Digest/Negotiate, and a Digest
# header's response= parameter sat after the scheme word.
# Any header whose name says auth/token/secret/key carries
# one too: X-Custom-Auth, Private-Token and Azure's
# Ocp-Apim-Subscription-Key all walked past a fixed list.
# Segment-exact header names: the substring form ate
# "author:", "authority:", "authorship:" and
# "credentialing:" whole, because auth/credential is a
# substring of each. A credential header names its
# segment ("x-custom-auth", "private-token",
# "proxy-authorization"); camel forms (AuthToken:) are
# read by the key patterns below.
_AUTH_HEADER = re.compile(
    r"(?i)(?<![A-Za-z0-9-])((?:(?:[a-z0-9]+-){0,8}"
    r"(?:authorization|authentication|authenticate|auth|"
    r"token|secret|password|passwd|credentials?|api-key|"
    r"access-key|subscription-key)"
    r"(?:-[a-z0-9]+){0,8}|[a-z0-9]+-key)\s*:\s*)[^\r\n]+")
# A bare Basic credential with no header name in front of it.
# The digit lookahead kept ordinary prose ("Basic
# authentication") intact, but a credential whose base64
# happens to hold no literal digit ("user:hunter2" encodes
# to dXNlcjpoaHVudGVyMg==) leaked whole beside the digit-
# carrying spelling, padding and all. A Basic value is
# base64 of user:password, so decode it: a colon in the
# decoded text is the credential, whatever its spelling.
# The old digit-and-case shape stays as a fallback for a
# token that does not decode. Negotiate/NTLM carry the same
# bare token with no header name; prose ("Negotiate
# authentication terms") has no digit, padding or second
# capital for the token shape to read.
_BASIC = re.compile(
    r"(?i)\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})"
    r"(?![A-Za-z0-9+/=])")
_SCHEME_TOKEN = re.compile(
    r"(?i)\b(Negotiate|NTLM)\s+([A-Za-z0-9+/=_-]{12,})"
    r"(?![A-Za-z0-9+/=_-])")


def _redact_basic(match):
    token = match.group(1)
    import base64

    try:
        decoded = base64.b64decode(
            token + "=" * (-len(token) % 4), validate=True)
    except ValueError:
        decoded = b""
    if b":" in decoded and all(
            0x20 <= byte < 0x7F for byte in decoded):
        return "Basic [redacted]"
    if any(char.isdigit() for char in token) and any(
            char.isupper() for char in token):
        return "Basic [redacted]"
    return match.group(0)


def _redact_scheme_token(match):
    token = match.group(2)
    if any(char.isdigit() or char in "+/=" for char in token) \
            or sum(char.isupper() for char in token) >= 2:
        return f"{match.group(1)} [redacted]"
    return match.group(0)
# A quoted key is how secrets actually arrive — pasted JSON or a
# Python dict. The key=value pattern above requires the separator
# straight after the key name, so {"password": "..."} walked
# through untouched, quotes and all. The prose guard the
# unquoted pattern carries was missing here and in every
# quoted/XML/two-argument twin below: {"passwordless":
# "true"}, {"secretary": "Jo"} and <tokenism> redacted.
# The twins also named signing_key but not the rest of
# the *_key family the unquoted pattern redacts:
# {"ssh_key": ...}, <master_key>...</master_key>,
# setenv('VAULT_KEY', ...) and a quoted multi-word
# master_key="two words" all leaked whole beside their
# unquoted twins; public_key and sort_key stay prose.
_QUOTED_SECRET = re.compile(
    r"""(?i)(["'][A-Za-z0-9_-]{0,64}(?:api[_-]?key|access[_-]?key|"""
    r"""private[_-]?key|secret|token|password|passwd|pwd|assertion|"""
    # {"auth": ...}, {"session": ...} and {"passphrase": ...}
    # leaked while their unquoted forms redacted.
    r"""credentials?|recovery[_-]?key|backup[_-]?key|signing[_-]?key|(?:ssh|gpg|pgp|rsa|tls|ssl|cert|certificate|ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_-]?host|host|bitlocker|filevault|master|encryption|decryption|deploy|licen[cs]e|product|serial|subscription|registration|activation|app|application|client|server|shared|preshared|consumer|account|vault|kms|root|jwt|webhook|keystore|truststore|wallet|database|db|data)[_-]?key|otp|auth|session|cookie|"""
    r"""pin|cvv2?|cvc|security[_-]?code|"""
    r"""verification[_-]?code|auth[_-]?code|"""
    r"""set-cookie|passphrase|passcode|totp|"""
    r"""seed[_-]?phrase|recovery[_-]?phrase|mnemonic|(?-i:(?:Key|Pass)(?![a-z]))|instrumentationkey|primarykey|secondarykey|(?:admin|user|db)pass)(?!(?:ary|ariat|ism|less|ship|ised|ized|ising|izing)\b)"""
    # An escaped quote inside the value ended the match
    # early and left the rest of the secret in the ledger:
    # {"password": "a\"bsecret"} kept bsecret.
    r"""[A-Za-z0-9_-]{0,64}["']\s*(?:=>|[:=])\s*["'])(?:\\.|[^"'\\])*(["'])""")
# Escaped JSON in a log line is the same quoted secret
# with a backslash before every quote:
# {\"password\": \"...\"} leaked whole beside its
# unescaped twin.
_ESCAPED_QUOTED_SECRET = re.compile(
    r"""(?i)(\\["'][A-Za-z0-9_-]{0,64}(?:api[_-]?key|access[_-]?key|"""
    r"""private[_-]?key|secret|token|password|passwd|pwd|"""
    r"""credentials?|recovery[_-]?key|backup[_-]?key|signing[_-]?key|(?:ssh|gpg|pgp|rsa|tls|ssl|cert|certificate|ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_-]?host|host|bitlocker|filevault|master|encryption|decryption|deploy|licen[cs]e|product|serial|subscription|registration|activation|app|application|client|server|shared|preshared|consumer|account|vault|kms|root|jwt|webhook|keystore|truststore|wallet|database|db|data)[_-]?key|otp|auth|session|cookie|"""
    r"""pin|cvv2?|cvc|passphrase|passcode|totp|(?-i:(?:Key|Pass)(?![a-z]))|instrumentationkey|primarykey|secondarykey|(?:admin|user|db)pass)(?!(?:ary|ariat|ism|less|ship|ised|ized|ising|izing)\b)"""
    r"""[A-Za-z0-9_-]{0,64}\\["']\s*(?:=>|[:=])\s*\\["'])"""
    r"""(?:\\\\.|[^"'\\])*(\\["'])""")
# A two-argument setter carries the label in the first
# argument and the secret in the second, with no = or :
# between them: SetEnvironmentVariable('PASSWORD', '...'),
# os.environ.setdefault('API_KEY', '...') and
# os.putenv('API_KEY', '...') all leaked whole. A
# non-secret key (PATH) and a one-argument getenv stay.
# Java's System.setProperty("api.key", ...) is the same
# setter with a dotted key name.
_TWO_ARG_SECRET = re.compile(
    r"""(?i)\b((?:setenvironmentvariable|setdefault|putenv|setproperty|"""
    r"""setenv)\s*\(\s*(["'])[A-Za-z0-9_.-]*"""
    r"""(?:api[._-]?key|access[._-]?key|private[._-]?key|secret|(?:ssh|gpg|pgp|rsa|tls|ssl|cert|certificate|ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_-]?host|host|bitlocker|filevault|master|encryption|decryption|deploy|licen[cs]e|product|serial|subscription|registration|activation|app|application|client|server|shared|preshared|consumer|account|vault|kms|root|jwt|webhook|keystore|truststore|wallet|database|db|data)[._-]?key|"""
    r"""token|password|passwd|pwd|credentials?|auth|session|"""
    r"""cookie|passphrase|passcode|totp|(?-i:(?:Key|Pass)(?![a-z]))|instrumentationkey|primarykey|secondarykey|(?:admin|user|db)pass)(?!(?:ary|ariat|ism|less|ship|ised|ized|ising|izing)\b)"""
    r"""[A-Za-z0-9_.-]*\2\s*,\s*)(["'])(?:\\.|[^"'\\])*\3""")
# A session cookie is a credential with an unremarkable name: the
# key=value patterns above never matched sessionid= or csrftoken=.
_COOKIE = re.compile(
    r"(?i)\b(cookie\d*\s*:\s*)[^\r\n]+"
    # The framework session names are the same credential:
    # PHPSESSID, JSESSIONID, ASP.NET_SessionId,
    # laravel_session, _session_id and a bare _csrf leaked
    # beside sessionid/connect.sid.
    r"|(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{0,64}(?:sessid|session[_-]?id|session)|"
    r"csrftoken|connect\.sid|_csrf)=[^\s;]+"
    # "sessionId: ..." and "csrf_token: ..." carry the
    # same credential with a colon; only the = form read.
    r"|\b(session[_-]?id|csrf[_-]?token|xsrf[_-]?token)"
    r"\s*[:=]\s*[^\s;]+"
    # The framework names with a colon leaked the same
    # way: "session: abc123secret", "laravel_session:
    # ..." and "connect.sid: ..." beside their = twins.
    # Credential-gated, so "session: morning" stays prose.
    r"|(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{0,64}"
    r"(?:sessid|session[_-]?id|session)"
    r"|csrftoken|connect\.sid|_csrf)\s*:\s*"
    r"(?=[^\s;]{0,128}?\d|[^\s;]{16,})[^\s;]+")
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=~]{8,}")
# A numeric JSON value under a secret key ({"pin": 1234})
# and an XML element (<password>...</password>) carry the
# same credential with no quotes for _QUOTED_SECRET to read.
_NUMERIC_SECRET = re.compile(
    r"""(?i)(["'][A-Za-z0-9_-]{0,64}(?:api[_-]?key|access[_-]?key|"""
    r"""private[_-]?key|secret|token|password|passwd|pwd|"""
    r"""credentials?|recovery[_-]?key|backup[_-]?key|signing[_-]?key|(?:ssh|gpg|pgp|rsa|tls|ssl|cert|certificate|ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_-]?host|host|bitlocker|filevault|master|encryption|decryption|deploy|licen[cs]e|product|serial|subscription|registration|activation|app|application|client|server|shared|preshared|consumer|account|vault|kms|root|jwt|webhook|keystore|truststore|wallet|database|db|data)[_-]?key|otp|auth|session|cookie|"""
    r"""pin|cvv2?|cvc|security[_-]?code|verification[_-]?code|"""
    r"""auth[_-]?code|passphrase|passcode|totp|(?-i:(?:Key|Pass)(?![a-z]))|instrumentationkey|primarykey|secondarykey|(?:admin|user|db)pass)(?!(?:ary|ariat|ism|less|ship|ised|ized|ising|izing)\b)"""
    r"""[A-Za-z0-9_-]{0,64}["']\s*[:=]\s*)-?\d+(?:\.\d+)?""")
_XML_SECRET = re.compile(
    # Attributes, a namespace prefix and a CDATA body are
    # the same element: <password type="text">, <x:password>
    # and <password><![CDATA[...]]> all leaked verbatim.
    r"(?i)(<([A-Za-z0-9_-]{1,64}:)?([A-Za-z0-9_-]{0,64}"
    r"(?:api[_-]?key|access[_-]?key|"
    r"private[_-]?key|secret|token|password|passwd|pwd|"
    r"credentials?|recovery[_-]?key|backup[_-]?key|signing[_-]?key|(?:ssh|gpg|pgp|rsa|tls|ssl|cert|certificate|ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_-]?host|host|bitlocker|filevault|master|encryption|decryption|deploy|licen[cs]e|product|serial|subscription|registration|activation|app|application|client|server|shared|preshared|consumer|account|vault|kms|root|jwt|webhook|keystore|truststore|wallet|database|db|data)[_-]?key|otp|auth|session|cookie|"
    r"pin|cvv2?|cvc|security[_-]?code|verification[_-]?code|"
    r"auth[_-]?code|passphrase|passcode|totp|assertion|"
    r"seed[_-]?phrase|recovery[_-]?phrase|mnemonic|"
    r"signaturevalue|encryptedassertion|(?-i:(?:Key|Pass)(?![a-z]))|instrumentationkey|primarykey|secondarykey|(?:admin|user|db)pass)(?!(?:ary|ariat|ism|less|ship|ised|ized|ising|izing)\b)"
    r"[A-Za-z0-9_-]{0,64})(?:\s[^>]*)?>)"
    r"(?:<!\[CDATA\[.*?\]\]>|[^<]*)"
    r"(</(?:[A-Za-z0-9_-]+:)?\3\s*>)", re.S)
# A self-closing element carries it in the value attribute:
# <password value="..."/> has no body to redact.
_XML_VALUE_SECRET = re.compile(
    r"""(?i)(<(?:[A-Za-z0-9_-]{1,64}:)?[A-Za-z0-9_-]{0,64}"""
    r"""(?:api[_-]?key|access[_-]?key|private[_-]?key|secret|"""
    r"""token|password|passwd|pwd|credentials?|recovery[_-]?key|backup[_-]?key|signing[_-]?key|(?:ssh|gpg|pgp|rsa|tls|ssl|cert|certificate|ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_-]?host|host|bitlocker|filevault|master|encryption|decryption|deploy|licen[cs]e|product|serial|subscription|registration|activation|app|application|client|server|shared|preshared|consumer|account|vault|kms|root|jwt|webhook|keystore|truststore|wallet|database|db|data)[_-]?key|"""
    r"""otp|auth|session|cookie|pin|cvv2?|cvc|passphrase|"""
    r"""passcode|totp|(?-i:(?:Key|Pass)(?![a-z]))|instrumentationkey|primarykey|secondarykey|(?:admin|user|db)pass)(?!(?:ary|ariat|ism|less|ship|ised|ized|ising|izing)\b)[A-Za-z0-9_-]{0,64}\s[^>]*?\bvalue\s*=\s*)"""
    r"""(?:"[^"]*"|'[^']*')""")
# PGP says PRIVATE KEY BLOCK, and a truncated paste has no END
# line at all; both left the key material in the ledger. A
# BEGIN marker with no END redacts to the end of the text —
# over-redacting a summary beats publishing half a key.
_PRIVATE_KEY = re.compile(
    # An OpenVPN static key block is key material with
    # no PRIVATE KEY wording; it leaked whole. An age
    # encrypted file and a git-crypt key block are the
    # same paste with no PRIVATE KEY wording: the age
    # ciphertext body and the git-crypt key material
    # were written to the ledger whole, beside the
    # Ansible Vault body already redacted. The age
    # public recipient (age1...) is meant to be shared
    # and stays readable.
    r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?"
    r"|OpenVPN Static key V1|AGE ENCRYPTED FILE"
    r"|GITCRYPTKEY)-----"
    r"(?:.*?-----END (?:[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?"
    r"|OpenVPN Static key V1|AGE ENCRYPTED FILE"
    r"|GITCRYPTKEY)-----|.*)",
    re.S | re.I)

# A passphrase is several words: "password: correct horse
# battery" redacted only "correct". The colon form takes the
# rest of the line, like an auth header. A quoted value under
# an unquoted key (token="two words") leaked its second word
# the same way.
_PASSPHRASE = re.compile(
    # "pass phrase: correct horse battery" leaked beside
    # the one-word passphrase spelling.
    r"(?i)\b((?:password|passwd|passphrase|pass phrase|pwd|pass|"
    r"api key|access key|private key|signing key|secret key|"
    r"wi-?fi key|wpa key|network key|shared key|"
    r"encryption key|security key|recovery key|backup key|"
    r"master key|client secret)"
    r"[\"']?\s*:\s*)[^\r\n]+")
_QUOTED_VALUE = re.compile(
    r"""(?i)((?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,64}(?:api[_-]?key|access[_-]?key|"""
    r"""private[_-]?key|secret|token|password|passwd|pwd|assertion|"""
    r"""passphrase|passcode|auth|session|cookie|(?:ssh|gpg|pgp|rsa|tls|ssl|cert|certificate|ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_-]?host|host|bitlocker|filevault|master|encryption|decryption|deploy|licen[cs]e|product|serial|subscription|registration|activation|app|application|client|server|shared|preshared|consumer|account|vault|kms|root|jwt|webhook|keystore|truststore|wallet|database|db|data)[_-]?key|(?-i:(?:Key|Pass)(?![a-z]))|instrumentationkey|primarykey|secondarykey|(?:admin|user|db)pass)(?!(?:ary|ariat|ism|less|ship|ised|ized|ising|izing)\b)"""
    r"""[A-Za-z0-9_-]{0,64}\s*(?:=>|[:=])\s*)(["'])[^"']*\2""")
# Secrets on a command line, recorded verbatim as a test
# command: --password value, curl -u user:pass, sshpass -p
# value, mysql -pvalue. None carries the key=value shape.
_CLI_SECRET = re.compile(
    # --with-token, --askpass and the *-on-stdin /
    # *-password-stdin flags are booleans: the generic
    # flag pattern ate the next word (a hostname, or
    # nothing) as their value and left the credential
    # fed on stdin standing. --authkey/--authtoken are
    # the same flag as --auth-key with no hyphen. A
    # boolean --token-auth/--secret-name flag ate the
    # following --password flag itself as its value and
    # left the password standing: a value starting with
    # -- is the next flag, not a credential. --otp,
    # --setup-key, --auth-key and flatpak's
    # --authenticator-arg carry the same credential.
    r"(?i)(--(?!(?:with-token|askpass)\b)[a-z0-9-]{0,64}?"
    r"(?:password|passwd|passphrase|passcode|"
    r"token|api[-_]?key|secret|credential|authkey|authtoken|"
    r"auth[-_]?key|setup[-_]?key|otp|authenticator-arg)"
    r"(?!(?:ary|ism|less|ship)\b)[a-z0-9-]{0,64}"
    r"(?<!-stdin)(?<!-fd)(?<!-file)(?:=|\s+))(?!--)\S+"
    # --auth value, whole flag only (--author is prose).
    r"|(--auth(?:=|\s+))(?!--)\S+"
    # A quoted value is several words: -p 'two words' kept
    # "words" under a \S+ match. A quoted user:password
    # pair is the same: -u "admin:two words" kept "words"
    # because the quote sat before the user, not the value.
    r"|((?<!\S)(?:-u|--user)(?:=|\s+)([\"'])[^\s:'\"]+:)"
    r"(?:(?!\4)[^\r\n])*\4"
    r"|((?<!\S)(?:-u|--user)(?:=|\s+)[^\s:]+:)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bsshpass\b(?:\s+-\w+)*\s+-p\s*)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    # The whole MySQL family takes the attached -pvalue:
    # mysqldump/mysqladmin/mysqlcheck leaked beside mysql
    # and mariadb-dump. Attached only — "-p db" is a prompt
    # plus a database name, not a password.
    r"|(\b(?:mysql|mariadb)[a-z-]*\b[^\r\n]*?\s-p)(?=\S)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    # docker/podman login -p value: --password was covered,
    # the short flag every tutorial uses was not.
    r"|(\b(?:docker|podman|nerdctl)\s+login\b[^\r\n]*?\s-p\s*)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    # A compound key name followed by its value, space
    # separated: "aws configure set aws_secret_access_key
    # wJalr..." and a .netrc "machine h login u password x"
    # carry no = or : for the key patterns to match. A
    # dash value is a flag, not the credential:
    # "mosquitto_passwd -b passwd alice hunter2" ate -b
    # and stranded the password.
    r"|((?<![A-Za-z0-9_])[A-Za-z0-9_]{0,64}_(?:secret|token|password|passwd|"
    r"api_key)[A-Za-z0-9_]{0,64}\s*(?:[:=]\s*)?)(?![-])\S+"
    r"|(\blogin\s+\S+\s+password\s+)\S+"
    # "login credentials admin hunter2" carries the pair
    # with no password label for the shape above.
    r"|(\blogin credentials?\s+\S+\s+)\S+"
    # "login: admin/hunter2secret" and the spaced slash
    # carry the pair the same way; the credential-look
    # gate keeps "login: admin / dashboard" prose.
    r"|(\blogin\s*(?:[:=]|\s-\s|\s+is\s+)\s*[^\s/]+"
    r"\s*/\s*)(?=[^\s]{0,128}?\d|[^\s]{10,})\S+"
    # "credentials - admin hunter2" carries the pair
    # behind a dash; the gate keeps "credentials -
    # handling guide" prose. The short label and the
    # slash/colon pair leaked beside it: "creds:
    # admin/hunter2secret", "creds admin/hunter2secret"
    # and "credentials are admin / hunter2secret". The
    # gate keeps "creds admin/dashboard" and
    # "credentials are handled by the vault" prose.
    r"|(\b(?:credentials?\s*"
    r"(?:[:=]|\s-\s|\s+(?:are|is)\s+)"
    r"|creds\s*(?:[:=]|\s-\s|\s+(?:are|is)\s+|\s+))"
    r"\s*[^\s/:]+(?:\s+|\s*/\s*|:))"
    r"(?=[^\s]{0,128}?\d|[^\s]{10,})\S+"
    # A passphrase sentence is several words: taking one
    # word left "horse battery" of "correct horse battery".
    # pwd/passwd are the same sentence, and "the password
    # for the database is ..." names its owner first.
    # "my password is: hunter2" leaked beside "the
    # password is hunter2": the colon after "is" broke
    # the sentence shape.
    r"|(\b(?:password|passphrase|pass phrase|pwd|passwd)"
    r"\s+(?:is|was|set to|changed to|reset to)"
    r"\s*:?\s+)[^\r\n]+"
    r"|(\b(?:password|passphrase)\s+(?:for|to)\s+"
    r"[^=\r\n]{1,60}?\s+is\s+)[^\r\n]+"
    r"|(\b(?:pin|otp|cvv2?|cvc|passcode|"
    r"verification code|security code|auth code|"
    r"2fa code|one[- ]time code)\s+is\s+)\S+"
    r"|(\b(?:seed phrase|recovery phrase|mnemonic|seed)"
    r"\s*(?:is\s+|[:=]\s*))[^\r\n]+"
    # "mnemonic phrase legal winner thank year" carries
    # no separator at all; four-plus lowercase words after
    # the label is the phrase, not prose about one. The
    # bare label is the same paste: "mnemonic legal winner
    # ..." and "seed legal winner ..." leaked whole, while
    # "mnemonic device helps memory" (three words after the
    # label) and "seed funding round closed" stay prose.
    r"|(\b(?:(?:mnemonic|seed|recovery|backup) phrase|"
    r"mnemonic(?! phrase\b)|seed(?! phrase\b))\s+)"
    r"(?:[a-z]+\s+){3,}[a-z]+(?m:\s*$)"
    # "the secret is ...", "api key is ..." and friends:
    # only the password spelling of the sentence was read.
    r"|(\b(?:secret|token|api[_ -]?key|access[_ -]?key|"
    r"private[_ -]?key|signing[_ -]?key|passphrase|"
    r"(?:ssh|gpg|pgp|rsa|tls|ssl|cert|certificate|ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_ -]?host|host|bitlocker|filevault|master)[_ -]?key|"
    # "the vault key is ...", "the session key is ..."
    # and their store-key twins leaked beside "the
    # master key is ...".
    r"(?:vault|kms|root|jwt|webhook|cookie|keystore|"
    r"truststore|wallet|database|db|data|session)"
    r"[_ -]?key|"
    r"client[_ -]?secret)\s+"
    r"(?:is|set to|changed to|reset to)\s*:?\s+)[^\r\n]+"
    # The other tenses are the same sentence: "password
    # will be hunter2secret", "token remains
    # hunter2secret" and "password equals hunter2secret"
    # leaked whole beside "password is ...". Unlike
    # is/was these verbs carry ordinary prose ("password
    # remains unchanged", "token will be rotated"), so
    # the value must look like a credential before the
    # rest of the line is taken.
    r"|(\b(?:password|passwd|passphrase|pass phrase|pwd|"
    r"secret|token|api[_ -]?key|access[_ -]?key|"
    r"private[_ -]?key|signing[_ -]?key|"
    r"client[_ -]?secret)\s+"
    r"(?:will be|shall be|would be|should be|must be|"
    r"remains|remained|stays|stayed|becomes|became|"
    r"equals|equal to)\s*:?\s+)"
    r"(?=[^\s]{0,128}?\d|(?-i:[^\s]{0,128}?[A-Z][^\s]{0,128}?[a-z]|"
    r"[^\s]{0,128}?[a-z][^\s]{0,128}?[A-Z])|[^\s]{10,})[^\r\n]+"
    # A hint carrying the password itself is the password
    # with a fig leaf: "password hint: hunter2secret"
    # leaked whole. Gated, so "password hint: your
    # first pet" stays the hint it claims to be.
    r"|(\bpassword hint\s*(?:is\s+|[:=]\s*))"
    r"(?=[^\s]{0,128}?\d|(?-i:[^\s]{0,128}?[A-Z][^\s]{0,128}?[a-z]|"
    r"[^\s]{0,128}?[a-z][^\s]{0,128}?[A-Z])|[^\s]{10,})\S+"
    # The spaced key with a colon: "access key: ..." had
    # neither the key=value shape nor the sentence form.
    r"|(\b(?:api key|access key|private key|signing key|"
    r"client secret)\s*[:=]\s*)\S+"
    # "pre-shared key is ...", "wpa key is ..." and
    # "wifi key: ..." leaked beside "api key is ...":
    # the space-label form read "is" as the value and
    # its credential gate rejected it.
    r"|(\b(?:pre[- ]shared key|wpa key|wi[- ]?fi key|"
    # "security key: ..." and "session cookie is ..."
    # leaked beside "wifi key: ..."/"session cookie X"
    # (the space form read "is" as the value).
    r"network key|shared key|encryption key|security key|"
    r"recovery key|backup key|master key|decryption key|"
    r"security answer|maiden name|"
    r"session cookie)"
    r"\s*(?:is\s+|[:=]\s*))\S+"
    # Plural backup/recovery codes are a list, not one
    # word: "backup codes: 1234-5678 9012-3456" leaked
    # whole beside the singular recovery_code= form.
    r"|(\b(?:snmp community|community string)"
    r"\s*(?:is\s+|[:=]\s*))\S+"
    r"|(\b(?:backup|recovery) codes?\s*"
    # "recovery code ABCD-EFGH-IJKL" has no separator and
    # does not start with a digit: the hyphen-group shape
    # is the code, while "recovery code review" stays prose.
    r"(?:is|are|[:=]|(?=\d)|"
    r"(?=[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+))\s*)[^\r\n]+"
    # A label and its value, space separated, is how the
    # secret is pasted from a note: "password hunter2",
    # "token abc123...", "api key abc123..." all leaked
    # beside their key=value twins. The value must look
    # like a credential (a digit, mixed case or ten-plus
    # characters) so "password reset", "token counter"
    # and "secret santa" stay prose.
    r"|(\b(?:password|passwd|passphrase|pwd|pw|token|secret|"
    # "privkey 0x..." is the label every wallet tool uses;
    # only the spelled-out private key form was read.
    r"api[_ -]?key|access[_ -]?key|private[_ -]?key|privkey|"
    # "secret key X", "session cookie X", "private seed X"
    # and "WPA key: X" leaked beside "api key X"; the
    # credential-look gate below keeps "secret key
    # rotation" and "session cookie handling" prose.
    r"secret[_ -]?key|session[_ -]?cookie|"
    r"private[_ -]?seed|wpa[_ -]?key|"
    r"pre[- ]shared[_ -]?key|shared[_ -]?key|"
    # A separator is required: with it optional, the
    # "secret" inside SG.SECRETVAL... ate the rest of a
    # SendGrid token before its own pattern could read it.
    r"encryption[_ -]?key|client[_ -]?secret|"
    r"wi[- ]?fi[_ -]?key|"
    # "wallet seed X", "seed phrase X", "network key X",
    # "ssh/deploy/licence/activation/product key X" leaked
    # beside "api key X"; their key=value twins redacted.
    r"wallet[_ -]?seed|seed[_ -]?phrase|network[_ -]?key|"
    r"ssh[_ -]?key|deploy[_ -]?key|licen[cs]e[_ -]?key|"
    r"(?:gpg|pgp|rsa|tls|ssl|cert|certificate|ecdsa|ed25519|x25519|curve25519|dsa|ec|aes|des|chacha|kerberos|ldap|radius|ipsec|wireguard|openvpn|vpn|saml|oidc|oauth|ssh[_ -]?host|host|bitlocker|filevault)[_ -]?key|"
    # "vault key X", "session key X" and their
    # store-key twins leaked beside "master key X";
    # the credential-look gate keeps "vault key
    # rotation" and "session key handling" prose.
    r"(?:vault|kms|root|jwt|webhook|cookie|keystore|"
    r"truststore|wallet|database|db|data|session)"
    r"[_ -]?key|"
    r"activation[_ -]?key|product[_ -]?key|"
    # "recovery key ABCD-EFGH", "master key ...",
    # "db pass hunter2", "credentials hunter2" and
    # "security answer Fluffy" leaked beside their
    # key=value twins; the credential-look gate below
    # keeps "master key insight" and "credentials
    # handling" prose.
    r"recovery[_ -]?key|backup[_ -]?key|master[_ -]?key|"
    r"decryption[_ -]?key|signing[_ -]?key|"
    r"(?:db|admin|database|root|user)[_ -]?pass|"
    r"cred(?:entials?)?|security[_ -]?answer|"
    r"(?:mother(?:'s)?[_ -]?)?maiden[_ -]?name|"
    r"saml[_ -]?response|kerberos[_ -]?ticket|assertion|"
    r"answer to (?:the )?security question)"
    # A dash, semicolon, pipe, comma or slash between
    # label and value is the same note paste:
    # "password - hunter2", "secret; hunter2" and
    # "api key | hunter2" leaked whole beside the
    # space and colon forms. The credential gate below
    # keeps "password - reset flow" prose.
    # An ellipsis is the same separator typed as a pause:
    # "password...hunter2secret" and "password… hunter2"
    # leaked whole beside the dash form.
    r"(?:\s+|\s*[:=]\s*|\s*[-;|,]\s+|\s*/\s*"
    r"|\s*(?:\.{3,}|…)\s*))"
    # "update-password --current-password hunter2": the
    # label ate the flag as its ten-plus-character value
    # and stranded the password. A value starting with
    # -- is the next flag, not a credential. A second
    # label is not the value either: "private key
    # passphrase hunter2" ate "passphrase" (ten-plus
    # characters) and stranded the password after it;
    # the second label redacts its own value.
    r"(?!--)(?!(?:passphrase|password|passwd|passcode|"
    r"token|secret|credentials?)\s+"
    r"(?:[^\s]{0,128}?\d|[^\s]{10,}))"
    r"(?=[^\s]{0,128}?\d|(?-i:[^\s]{0,128}?[A-Z][^\s]{0,128}?[a-z]|"
    r"[^\s]{0,128}?[a-z][^\s]{0,128}?[A-Z])|[^\s]{10,})\S+"
    # Redis AUTH, one or two arguments, and PowerShell's
    # -Password / ConvertTo-SecureString spellings carry
    # the same credential with no separator at all.
    # Redis AUTH, but not "gh/crane/doctl auth login ...":
    # the two-argument form ate the word after login (a
    # registry hostname, --with-token, --access-token) as
    # the password and left the real credential standing.
    r"|(\bAUTH\s+(?!(?:login|init|register|status|logout|"
    r"refresh|switch|token)\b)(?:\S+\s+)?)"
    r"(?![-\s])(?=[^\s]{0,128}?\d|[^\s]{10,})\S+"
    # PowerShell's -Password, not the suffix of
    # add-generic-password: that match ate "-a" and left
    # the -w password standing (the security form below).
    # The lookbehind also refuses a hyphen: "-password"
    # inside "--password --verbose hunter2" matched here
    # and ate the next flag as its value.
    r"|((?<![A-Za-z0-9-])-(?:Password|Passphrase|Token|"
    r"Secret|ApiKey)(?:=|\s+))"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|(?!--)\S+)"
    r"|(\bConvertTo-SecureString\s+(?:-String\s+)?)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    # The short-flag password forms every tutorial records:
    # ssh-keygen -N, zip/unzip -P and 7z -pvalue leaked
    # beside sshpass -p and mysql -pvalue, as did the
    # positional passwords of htpasswd and openssl passwd
    # (which redacted its -6 flag and kept the password).
    # ssh-keygen -P is the old passphrase beside -N's new
    # one; rar/unrar -pvalue, openssl enc -k value, the
    # keytool/jarsigner -storepass/-keypass space forms
    # and az login -p leaked beside zip -P and 7z -pvalue.
    r"|(\bssh-keygen\b[^\r\n]*?\s-(?-i:[NP])\s*)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\b(?:zip|unzip)\b[^\r\n]*?\s-P\s*)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\b7z(?:a)?\b[^\r\n]*?\s-p)(?=\S)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\b(?:rar|unrar)\b[^\r\n]*?\s-p\s*)(?=\S)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bopenssl\s+enc\b[^\r\n]*?\s-k\s*)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|((?:^|\s)-(?:storepass|keypass)\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\baz\s+login\b[^\r\n]*?\s-p\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bhtpasswd\s+-\w*n\w*\s+\S+\s+)\S+"
    r"|(\bhtpasswd\s+-\w*b\w*\s+\S+\s+\S+\s+)\S+"
    r"|(\bopenssl\s+passwd\b"
    r"(?:\s+(?:-salt\s+\S+|-\w+))*\s+)\S+"
    r"|(\bansible-vault\s+encrypt_string\s+"
    r"(?:--\S+(?:\s+\S+)?\s+)*?)\S+"
    # The positional passwords of the account tools:
    # "net user admin Hunter2 /add" and a useradd -p
    # hash leaked beside htpasswd's. A flag or the "*"
    # prompt after the name is not a password.
    r"|(\bnet\s+user\s+\S+\s+)(?![/*])"
    r"(?=[^\s]{0,128}?\d|(?-i:[^\s]{0,128}?[A-Z][^\s]{0,128}?[a-z]|"
    r"[^\s]{0,128}?[a-z][^\s]{0,128}?[A-Z])|[^\s]{10,})\S+"
    r"|(\b(?:useradd|usermod)\b[^\r\n]*?\s-p\s*)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    # mkpasswd's positional password leaked beside
    # htpasswd's and openssl passwd's.
    r"|(\bmkpasswd\b(?:\s+(?:-[mSRP]\s+\S+|--\w+(?:=\S+)?"
    r"|-\w+))*\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    # The database/queue clients' short password flags
    # leaked beside mysql -pvalue: redis-cli -a/--pass,
    # mongo/cqlsh -p, mosquitto -P, lftp -u user,pass, and
    # the positional passwords of rabbitmqctl add_user and
    # etcdctl user add user:pass.
    r"|(\bredis-cli\b[^\r\n]*?\s(?:-a|--pass)(?:=|\s+))"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\b(?:mongo|mongosh|cqlsh)\b[^\r\n]*?\s-p\s*)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bmosquitto_(?:pub|sub)\b[^\r\n]*?\s-P\s*)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\blftp\b[^\r\n]*?\s-u\s*[^\s,]+,)\S+"
    r"|(\brabbitmqctl\s+add_user\s+\S+\s+)\S+"
    r"|(\betcdctl\s+user\s+add\s+[^\s:]+:)\S+"
    # Positional and short-flag credentials the generic
    # shapes miss: dscl/security (macOS account tools,
    # whose password the label patterns ate around),
    # pulumi's boolean --secret, package-manager config
    # setters, composer/vault/ngrok positional tokens,
    # smbclient's user%password, doctl's -t, the other
    # registry logins' -p, twine/ncftp -p, gem --key and
    # sonar.login.
    r"|(\bdscl\b[^\r\n]*?\s-passwd\s+\S+\s+)"
    r"\S+(?:\s+(?![-&;|])\S+)?"
    r"|(\bsecurity\s+add-(?:generic|internet)-password\b"
    r"[^\r\n]*?\s-w\s+)\S+"
    r"|(\bpulumi\s+config\s+set\b[^\r\n]*?--secret\s+"
    r"\S+\s+)\S+"
    r"|(\bpulumi\s+config\s+set\s+(?:--\S+\s+)*\S+\s+)"
    r"\S+(?=\s+--secret\b)"
    r"|(\b(?:yarn|npm|pnpm)\s+config\s+set\s+"
    r"\S*(?:token|password|secret|auth)\S*\s+)\S+"
    r"|(\bcomposer\s+config\b[^\r\n]*?\b(?:github-oauth|"
    r"gitlab-token|bitbucket-oauth)\.\S+\s+)\S+"
    r"|(\bcomposer\s+config\b[^\r\n]*?\bhttp-basic\.\S+"
    r"\s+\S+\s+)\S+"
    r"|(\bvault\s+login\s+)(?!-)\S+"
    r"|(\bngrok\s+(?:config\s+add-authtoken|authtoken)"
    r"\s+)\S+"
    r"|(\bsmbclient\b[^\r\n]*?(?:-U|--user)(?:=|\s+)"
    r"['\"]?[^\s%'\\\"]+(?:\\[^\s%'\\\"]+)?%)[^\s'\"]+"
    r"|(\bdoctl\b[^\r\n]*?\s-t\s+)\S+"
    r"|(\b(?:helm\s+registry|skopeo|oras|buildah|nerdctl|"
    r"crane(?:\s+auth)?)\s+login\b[^\r\n]*?\s-p\s*)\S+"
    r"|(\btwine\s+upload\b[^\r\n]*?\s-p\s+)\S+"
    r"|(\bncftp\b[^\r\n]*?\s-p\s+)\S+"
    r"|(\bgem\s+push\b[^\r\n]*?--key(?:=|\s+))\S+"
    r"|(-Dsonar\.(?:login|password)=)\S+"
    r"|(\bknife\s+(?:client|user)\s+create\s+\S+\s+)\S+"
    r"|(\bchef-server-ctl\s+user-create\s+"
    r"(?:\S+\s+){4})\S+"
    # Positional/short-flag credentials of the deploy and
    # database tools: vercel env add ate the environment
    # name as the API_KEY label's value and left the secret
    # standing; cargo login and nuget setapikey/push take
    # the token positionally; sqlcmd/osql/bcp/tsql/sqsh
    # take -P; isql/iusql take DSN user password; certutil
    # takes -p; keytool's -srcstorepass/-deststorepass
    # leaked beside -storepass; dotnet nuget push takes
    # -k; pass/gopass insert with a second positional is
    # the password itself.
    r"|(\bvercel\s+env\s+add\s+\S+\s+"
    r"(?:production|preview|development)\s+)(?!<)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bcargo\s+login\s+"
    r"(?:--registry(?:=\S+|\s+\S+)\s+)?)(?!-)\S+"
    r"|(\bnuget\s+setapikey\s+)(?!-)\S+"
    r"|(\bnuget\s+push\s+\S+\s+)(?!-)\S+"
    r"|(\bdotnet\s+nuget\s+push\b[^\r\n]*?\s-k\s+)\S+"
    r"|(\b(?:sqlcmd|osql|bcp|tsql|sqsh)\b[^\r\n]*?"
    r"\s-P\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\b(?:isql|iusql)\b(?:\s+-\w+)*"
    r"\s+(?!-)\S+\s+(?!-)\S+\s+)(?![-<])\S+"
    r"|(\bcertutil\b[^\r\n]*?\s-p\s+)\S+"
    r"|((?:^|\s)-(?:src|dest)(?:storepass|keypass)\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\b(?:pass|gopass)\s+insert\b"
    r"(?:\s+-\w+)*\s+(?!-)\S+\s+)(?![-<])\S+"
    # The next positional/short-flag family leaked whole:
    # poetry's pypi-token/http-basic config setters (the
    # yarn/npm/pnpm setters were read, poetry's was not),
    # choco apikey --key beside gem push --key, rclone's
    # obscure argument and config-create secret pairs,
    # smbpasswd's user-plus-password positional, a dotted
    # firebase functions:config:set key, az keyvault's
    # --value, mqtt's -P beside mosquitto's, the LDAP
    # clients' -w bind password, SNMP's -A/-X passphrases
    # and -c community string, and ipmitool's -P.
    r"|(\bpoetry\s+config\s+pypi-token\.\S+\s+)(?!-)\S+"
    r"|(\bpoetry\s+config\s+http-basic\.\S+\s+\S+\s+)(?!-)\S+"
    r"|(\bchoco\s+apikey\b[^\r\n]*?--key(?:=|\s+))\S+"
    r"|(\brclone\s+obscure\s+)(?!-)\S+"
    r"|(\brclone\s+config\s+(?:create|update)\b[^\r\n]*?"
    r"\b\w*(?:secret|password|passwd|token)\w*\s+)(?!-)\S+"
    r"|(\bsmbpasswd\s+(?:-\w+\s+)?(?!-)\S+\s+)(?![-<])\S+"
    r"|(\b[\w-]+\.(?:key|token|secret|password|passwd|"
    r"api_key)=)\S+"
    r"|(\baz\s+keyvault\s+secret\s+set\b[^\r\n]*?"
    r"--value(?:=|\s+))(?!@-)\S+"
    r"|(\bmqtt\s+(?:pub|sub)\b[^\r\n]*?\s(?-i:-P)\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bldap(?:search|modify|add|delete|whoami|compare|"
    r"modrdn|passwd)\b[^\r\n]*?\s(?-i:-w)\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bldappasswd\b[^\r\n]*?\s(?-i:-[sa])\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bsnmp(?:walk|get|getnext|bulkget|set|table|delta)\b"
    r"[^\r\n]*?\s-(?-i:[AXc])\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bipmitool\b[^\r\n]*?\s(?-i:-P)\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    # The next positional/short-flag family leaked whole:
    # rabbitmqctl change_password (add_user was read; the
    # label pattern ate the username and stranded the new
    # password), mosquitto's --pw and mosquitto_passwd -b,
    # bw login/unlock, cf login -p, swift -K, mc alias
    # set's secret key, hatch publish -a, perforce/p4
    # login -p and the global p4 -P, tfvc's /login:user,pass,
    # Oracle's user/pass@db positional, db2's USING clause,
    # nodetool -pw, cypher-shell -p, vault operator unseal
    # and cloudflared service install's tunnel token.
    r"|(\brabbitmqctl\s+change_password\s+\S+\s+)\S+"
    r"|(\bmosquitto_(?:pub|sub)\b[^\r\n]*?\s--pw(?:=|\s+))"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bmosquitto_passwd\s+-b\s+\S+\s+\S+\s+)\S+"
    r"|(\bbw\s+login\s+(?!-)\S+@\S+\s+)(?!-)\S+"
    r"|(\bbw\s+unlock\s+)(?!-)\S+"
    r"|(\bcf\s+login\b[^\r\n]*?\s-p\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bswift\b[^\r\n]*?\s(?-i:-K)\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bmc\s+alias\s+set\s+\S+\s+\S+\s+\S+\s+)(?!-)\S+"
    r"|(\bhatch\s+publish\b[^\r\n]*?\s-a\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\b(?:perforce|p4)\s+login\b[^\r\n]*?\s-p\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bp4\b[^\r\n]*?\s(?-i:-P)\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\b(?:tfvc|tf)\b[^\r\n]*?/login:[^,\s]+,)[^\s]+"
    r"|(\b(?:sqlplus|expdp|impdp)\s+(?:-\w+\s+)*"
    r"[\w$#]+/)[^\s@]+(?=@)"
    r"|(\bsqlldr\b[^\r\n]*?\buserid=[\w$#]+/)[^\s@]+(?=@)"
    r"|(\bdb2\s+connect\b[^\r\n]*?\busing\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bnodetool\b[^\r\n]*?\s-pw\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bcypher-shell\b[^\r\n]*?\s-p\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bvault\s+operator\s+unseal\s+)(?!-)\S+"
    r"|(\bcloudflared\s+service\s+install\s+)(?!-)\S+"
    # bundle config set <host> user:token is the registry
    # credential, and the bare-token spelling beside it;
    # the path form (set path vendor/bundle) and a mirror
    # URL value stay readable.
    r"|(\bbundle\s+config\s+set\s+(?:--\w+\s+)*"
    r"[\w.-]*\.[\w.-]+\s+)"
    r"(?:[^\s:]+:\S+|(?![^\s]*://)"
    r"(?=[^\s]{0,128}?\d|[^\s]{10,})\S+)"
    # A password fed on stdin is the echo/printf argument
    # itself: "echo hunter2 | sudo -S ls", the printf
    # spelling, passwd --stdin, gh --with-token, pass
    # insert -e, openconnect --passwd-on-stdin and the
    # registry logins' --password-stdin all recorded it
    # whole. Without the stdin flag the echo is just an
    # echo and stays.
    r"|(\b(?:echo\s+|printf\s+"
    r"(?:(?:'[^'\r\n]*'|\"[^\"\r\n]*\")\s+(?=[^\s|])"
    r"|(?=[^\s|]))))"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|[^\r\n|]+?)"
    r"(?=\s*\|\s*(?:sudo\b[^\r\n]*?\s-S\b"
    r"|passwd\b(?:\s+--stdin)?(?:\s+[A-Za-z_][\w-]*)?"
    r"\s*(?=$|[;&|#])"
    r"|gpg\b[^\r\n]*?--passphrase-fd\s+0\b"
    r"|gh\s+auth\s+login\b[^\r\n]*?--with-token\b"
    r"|pass\s+insert\b"
    r"|openconnect\b[^\r\n]*?--passwd-on-stdin\b"
    r"|(?:docker|podman|nerdctl|helm\s+registry)\s+login\b"
    r"[^\r\n]*?--password-stdin\b"
    # wrangler/firebase/fly/vercel secret setters read the
    # value on stdin the same way; the echo argument is
    # the secret and recorded whole.
    r"|wrangler\s+secret\s+put\b"
    r"|firebase\s+functions:secrets:set\b"
    r"|fly(?:ctl)?\s+secrets\s+(?:import|set)\b"
    # gcloud secrets --data-file=- and az keyvault
    # --value @- read the secret on stdin the same way.
    r"|gcloud\s+secrets\s+(?:create|versions\s+add)\b"
    r"[^\r\n]*?--data-file=-(?![\w-])"
    r"|az\s+keyvault\s+secret\s+set\b[^\r\n]*?--value\s+@-"
    # docker/podman secret create and az devops login
    # read the secret/PAT on stdin the same way; the
    # echo argument recorded whole beside sudo -S.
    r"|(?:docker|podman)\s+secret\s+create\b"
    r"|az\s+devops\s+login\b"
    r"|vercel\s+env\s+add\b))"
    # The here-string spelling of the same stdin feed:
    # only sudo -S was read, so a registry login, pass
    # insert, wrangler/firebase/vercel secret setter fed
    # with <<< recorded the password whole.
    r"|(\b(?:sudo\b[^\r\n]*?\s-S\b"
    r"|(?:docker|podman|nerdctl|buildah|"
    r"helm\s+registry)\s+login\b"
    r"[^\r\n]*?--password-stdin\b"
    r"|(?:pass|gopass)\s+insert\b"
    r"|wrangler\s+secret\s+put\b"
    r"|firebase\s+functions:secrets:set\b"
    r"|gcloud\s+secrets\s+(?:create|versions\s+add)\b"
    r"[^\r\n]*?--data-file=-(?![\w-])"
    r"|vercel\s+env\s+add\b"
    r"|(?:docker|podman)\s+secret\s+create\b"
    r"|az\s+devops\s+login\b"
    r"|gh\s+auth\s+login\b[^\r\n]*?--with-token\b"
    r"|passwd\b[^\r\n]*?--stdin\b)"
    r"[^\r\n]*?<<<\s*)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    # The Windows account tools and the next positional
    # family leaked whole beside net user: net use's
    # password after /user:, schtasks /rp (and /p for a
    # remote host), psexec -p, winrs -p:, 7z's spaced -p
    # beside the attached form, pdftk's user_pw/owner_pw/
    # input_pw, codecov -t, SQL's IDENTIFIED BY, Mongo's
    # db.auth second argument, Redis CONFIG SET
    # requirepass, an LDIF userPassword:: (the double
    # colon is base64, and the key=value shape ate the
    # second colon as the value), kadmin -pw, the
    # two/three-argument code credentials
    # (NetworkCredential, getConnection), a curlrc
    # user = name:password line and a .pgpass line.
    r"|(\bnet\s+use\b[^\r\n]*?/user:\S+\s+)(?![/*])\S+"
    r"|(\bnet\s+use\s+\\\\\S+\s+)(?![/*])"
    r"(?=[^\s]{0,128}?\d|[^\s]{10,})\S+"
    r"|(\bschtasks\b[^\r\n]*?/(?:rp|p)\s+)\S+"
    r"|(\bpsexec(?:64)?\b[^\r\n]*?\s-p\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bwinrs\b[^\r\n]*?\s-p[:\s]\s*)\S+"
    r"|(\b7z(?:a)?\b[^\r\n]*?\s-p\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\b(?:user_pw|owner_pw|input_pw)\s+)\S+"
    r"|(\bcodecov\b[^\r\n]*?\s-t\s+)\S+"
    r"|(\bIDENTIFIED\s+BY\s+)"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)"
    r"|(\bdb\.auth\s*\(\s*(?:\"[^\"]*\"|'[^']*')"
    r"\s*,\s*)(?:\"[^\"]*\"|'[^']*')"
    r"|(\bdb\.auth\s*\(\s*)(?:\"[^\"]*\"|'[^']*')"
    r"|(\bCONFIG\s+SET\s+(?:requirepass|masterauth)\s+)\S+"
    r"|(\b[A-Za-z]*[Pp]assword::\s*)\S+"
    r"|(\b(?:kadmin(?:\.local)?|addprinc)\b[^\r\n]*?"
    r"\s-pw\s+)\S+"
    r"|(\bNetworkCredential\s*\(\s*"
    r"(?:\"[^\"]*\"|'[^']*')\s*,\s*)"
    r"(?:\"[^\"]*\"|'[^']*')"
    r"|(\bgetConnection\s*\([^,]+,\s*"
    r"(?:\"[^\"]*\"|'[^']*')\s*,\s*)"
    r"(?:\"[^\"]*\"|'[^']*')"
    r"|(\b(?:proxy-)?user\s*=\s*[\"']?[^\s:'\"]+:)"
    r"[^\s'\"]+"
    r"|((?:^|(?<=\s))[\w.-]+:\d{2,5}:[^:\s]+:"
    r"[^:\s]+:)\S+")


# One command can carry two flag secrets (snmp -A and -X,
# ldappasswd -w and -s): the CLI pattern above consumes
# the command name with the first, so the second flag had
# no prefix left to match and leaked. Re-applying this
# narrower pattern, refusing an already-redacted value,
# walks to the next flag each pass.
_MULTI_FLAG_SECRET = re.compile(
    r"(?i)(\b(?:snmp(?:walk|get|getnext|bulkget|set|table|"
    r"delta)\b[^;\r\n]*?\s(?-i:-[AXc])\s+"
    r"|ldappasswd\b[^;\r\n]*?\s(?-i:-[wsa])\s+))"
    r"(?!\[redacted\])"
    r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)")


# A labelled one-time code, however it is spaced: the
# colon form ("verification code: 123456") had neither the
# key=value shape nor the "is" sentence, and a spaced code
# ("otp: 123 456", "pin: 1 2 3 4") kept every group after
# the first under a \S+ match.
_CODE_LABEL = re.compile(
    r"(?i)\b((?:(?:verification|security|auth|2fa|mfa|login|"
    r"sign[- ]in|confirmation|"
    # "totp code is ..." and "authenticator code: ..."
    # leaked beside "2fa code: ...", as did the spelled
    # "two-factor code 123456" and "two factor
    # authentication code" forms beside "2fa code".
    r"totp|authenticator|one[- ]time|otp|"
    r"two[- ]factor(?: authentication)?|"
    r"2[- ]factor(?: authentication)?) code|otp|"
    r"pin(?: number)?|cvv2?|cvc|"
    r"passcode)"
    # No separator at all ("verification code 123456",
    # "cvv 123") is how the message actually arrives; the
    # digit gate keeps "pin the version" prose. "Your code
    # is 123456" names no code type at all.
    r"\s*(?:is|:|=|(?=\d))\s*)(?:\d(?:[ ]?\d){2,}|\S+)"
    # The physical codes are the same credential with a
    # place attached: "pin code is 4321", "door code:
    # 7788" and "access code 7788" leaked beside "pin is
    # 4321". Digit-gated, so "access code review is
    # done" and "door code rotation is monthly" stay
    # prose.
    # The garage/buzzer/intercom/keypad/key spellings and
    # a combination ("safe combination: 12 34 56",
    # "combination is 12-34-56") leaked beside door code.
    r"|\b((?:pin|door|access|alarm|unlock|reset|gate|"
    r"entry|safe|locker|garage|buzzer|intercom|keypad|"
    r"key) code\s*(?:is|:|=|(?=\d))\s*)"
    r"\d(?:[ ]?\d){2,}"
    r"|\b((?:(?:safe|locker|gate|door)\s+)?combination"
    r"\s*(?:is|:|=|(?=\d))\s*)\d[\d -]*\d"
    r"|\b((?:your|the) code\s+is\s+)\d(?:[ ]?\d){2,}")

# Dotted/underscored/slashed groups are how cards are typed
# into notes (4111.1111.1111.1111, 4111_1111_...,
# 4111/1111/...); the Luhn gate keeps order ids.
_CARD = re.compile(r"\b(?:\d[ ._/ \t-]?){12,18}\d\b")
# IBANs are case-insensitive identifiers: the lowercase
# form walked past an uppercase-only pattern, and the
# dotted/underscored groupings past a space/hyphen one.
# The mod-97 gate keeps ordinary words readable.
_IBAN = re.compile(
    r"\b[A-Za-z]{2}\d{2}(?:[ ._-]?[A-Za-z0-9]{4}){2,7}"
    r"(?:[ ._-]?[A-Za-z0-9]{1,3})?\b")


def _redact_payment(text: str) -> str:
    """Card numbers and IBANs pasted into a summary.

    Checksum-gated (Luhn / mod-97) so ordinary long numbers
    — order ids, timestamps — stay readable; a number that
    passes its payment checksum is a payment credential."""

    def card(match):
        digits = re.sub(r"\D", "", match.group(0))
        if not 13 <= len(digits) <= 19:
            return match.group(0)
        total = 0
        for i, char in enumerate(reversed(digits)):
            value = int(char)
            if i % 2:
                value = value * 2 - 9 if value > 4 else value * 2
            total += value
        return "[redacted]" if total % 10 == 0 else match.group(0)

    def iban(match):
        compact = re.sub(r"[ ._-]", "", match.group(0))
        rearranged = compact[4:] + compact[:4]
        numeric = "".join(
            str(int(char, 36)) for char in rearranged)
        return "[redacted]" if int(numeric) % 97 == 1 \
            else match.group(0)

    out = _IBAN.sub(iban, _CARD.sub(card, text))
    # Labelled bank/identity numbers are payment credentials
    # too: a sort code with its account number, a National
    # Insurance number and an SSN all walked past the card
    # and IBAN checks. Label-gated (the NI shape alone is
    # distinctive enough bare) so order ids stay readable.
    # The key=value spellings of the same labels leaked:
    # sort_code=040675, account_no=12345678 and
    # passport_no=... walked past patterns that only knew
    # the spaced label and the hyphenated value.
    # The sentence spelling of every label below ("sort
    # code is ...", "passport number is ...", "utr is
    # ...") leaked beside its colon twin; the digit and
    # shape gates keep the prose readable.
    out = re.sub(
        r"(?i)\b(sort[\s_-]?code\s*(?:is\s+|[:=#]\s*)?)"
        r"(?:\d{2}[- ]\d{2}[- ]\d{2}|\d{6})\b",
        r"\1[redacted]", out)
    out = re.sub(
        # "account number is 12345678" leaked beside the
        # colon form; the digit gate keeps prose readable.
        r"(?i)\b(account[\s_-]*(?:number|no\.?|#)?"
        r"\s*(?:is\s+|[:=#]\s*)?)"
        r"(?:\d{8}|\d{4}[ -]\d{4})\b",
        r"\1[redacted]", out)
    out = re.sub(
        r"(?i)\b(routing\s*(?:number|no\.?)?\s*(?:is\s+|[:#]\s*)?)\d{9}\b",
        r"\1[redacted]", out)
    out = re.sub(
        r"(?i)\b(?:ssn|social security(?: number)?)"
        r"\s*(?:is\s+|[:#]\s*)?"
        # A labelled SSN with no separators ("ssn is
        # 123456789") leaked beside the grouped form.
        r"(?:\d{3}[- ]\d{2}[- ]\d{4}|\d{9})\b",
        "[redacted]", out)
    out = re.sub(
        r"(?i)\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?"
        r"\d{2} ?\d{2} ?[A-D]\b",
        "[redacted]", out)
    # Labelled identity documents/dates are the same class
    # as the SSN/NI numbers above; unlabelled dates and
    # document-shaped order ids stay readable.
    # A spaced passport number is the same document in
    # groups ("123 456 789"); a digit must appear somewhere
    # so prose after the label stays readable.
    out = re.sub(
        r"(?i)\b(passport[\s_-]*(?:number|no\.?|#)?\s*(?:is\s+|[:=#]\s*)?)"
        r"(?=[A-Za-z0-9 ]*\d)[A-Za-z0-9]{3,12}"
        r"(?: (?=[A-Za-z0-9]*\d)[A-Za-z0-9]{2,12}){0,3}\b",
        r"\1[redacted]", out)
    out = re.sub(
        r"(?i)\b((?:date of birth|dob|born)(?:\s+(?:on|is))?\s*[:#]?\s*)"
        r"\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}\b",
        r"\1[redacted]", out)
    # Month-name dates are the same date of birth written
    # out: "12 October 2005" and "October 12, 2005" leaked
    # beside their numeric spellings.
    month = (r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|"
             r"apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|"
             r"sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|"
             r"dec(?:ember)?)")
    # Labelled identity numbers beside the SSN/NI forms:
    # an NHS number, a driving licence number, a UTR, a
    # phone number and a card expiry all leaked verbatim.
    # Label-gated, so order ids and dates stay readable.
    out = re.sub(
        r"(?i)\b(nhs[\s_-]*(?:number|no\.?)?\s*(?:is\s+|[:=#]\s*)?)"
        r"\d{3}[ -]?\d{3}[ -]?\d{4}\b",
        r"\1[redacted]", out)
    out = re.sub(
        r"(?i)\b(driving[\s_-]+licen[cs]e[\s_-]*(?:number|no\.?)?"
        r"\s*(?:is\s+|[:=#]\s*)?)(?=[A-Za-z0-9]*\d)"
        r"[A-Za-z0-9]{8,18}\b",
        r"\1[redacted]", out)
    out = re.sub(
        r"(?i)\b((?:utr|unique taxpayer reference)"
        r"\s*(?:is\s+|[:=#]\s*)?)\d{10}\b",
        r"\1[redacted]", out)
    out = re.sub(
        r"(?i)\b((?:card\s+)?expiry(?:\s+date)?|valid thru"
        r"|valid (?:to|until)|exp|expires)"
        r"\s*[:=#]?\s*\d{1,2}/\d{2,4}\b",
        r"\1 [redacted]", out)

    def _phone(match):
        digits = re.sub(r"\D", "", match.group(2))
        return (match.group(1) + "[redacted]"
                if len(digits) >= 10 else match.group(0))

    out = re.sub(
        r"(?i)\b((?:mobile|phone|telephone|tel)"
        r"(?:\s+number)?\s*(?:is\s*)?[:=#]?\s*)"
        # The parenthesised/dashed spelling is the same
        # number: "phone: +1 (415) 555-0132" leaked beside
        # the spaced form.
        r"(\+?\(?\d[\d ().-]{8,}\d)\b",
        _phone, out)
    out = re.sub(
        r"(?i)\b((?:date of birth|dob|born)(?:\s+(?:on|is))?\s*[:#]?\s*)"
        r"(?:\d{1,2}(?:st|nd|rd|th)?\s+(?:of\s+)?" + month +
        r"\s+\d{4}|" + month + r"\s+\d{1,2}(?:st|nd|rd|th)?,?"
        r"\s+\d{4})\b",
        r"\1[redacted]", out)
    # date_of_birth=2005-10-12 and
    # national_insurance_number=QQ123456C are the same
    # identity fields in key=value form; a security answer
    # and a mother's maiden name are credentials outright.
    out = re.sub(
        r"(?i)\b((?:date[\s_-]*of[\s_-]*birth|dob)"
        r"\s*[:=#]\s*)\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}\b",
        r"\1[redacted]", out)
    out = re.sub(
        r"(?i)\b((?:national[\s_-]*insurance"
        # "my NI number is ..." leaked beside the colon
        # form every other identity label already read.
        r"(?:[\s_-]*number)?|ni[\s_-]*number)"
        r"\s*(?:is\s+|[:=#]\s*)?)"
        r"[A-Za-z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-Za-z]\b",
        r"\1[redacted]", out)
    out = re.sub(
        r"(?i)\b((?:security[\s_-]*(?:question[\s_-]*)?answer"
        r"|mother'?s[\s_-]*maiden[\s_-]*name|maiden[\s_-]*name"
        # A memorable word/date is the same bank credential
        # as a security answer, and "mother maiden name"
        # without the possessive leaked beside it.
        r"|mother[\s_-]*maiden[\s_-]*name"
        r"|memorable[\s_-]*(?:word|date|answer)"
        # "secret answer: ..." and the "is" sentence
        # ("security answer is ...", "mother's maiden
        # name is ...") leaked beside the colon forms.
        r"|secret[\s_-]*answer)"
        r"\s*(?:is\s+|[:=#]\s*))[^\r\n]+",
        r"\1[redacted]", out)
    # Tax and licence identifiers beside the UTR/driving
    # licence forms: tax_id=, taxpayer id, the US "driver
    # license" spelling and acct/a/c account labels all
    # leaked verbatim. Label-gated, so order ids stay.
    out = re.sub(
        r"(?i)\b((?:tax[\s_-]*(?:id|number|no\.?)|taxpayer"
        # "drivers license: ..." (plural, no apostrophe)
        # leaked beside "driver license number: ...".
        r"[\s_-]*(?:id|number)|drivers?'?[\s_-]*licen[cs]e"
        r"(?:[\s_-]*(?:number|no\.?))?|acct[\s_-]*(?:number|no\.?)"
        r"|a/c[\s_-]*(?:number|no\.?)"
        r"|licen[cs]e[\s_-]*(?:number|no\.?)"
        # The digit gate keeps "licence number is
        # required" prose; every real value carries one.
        r")\s*(?:is\s+|[:=#]\s*)?)(?=[A-Za-z0-9-]*\d)"
        r"[A-Za-z0-9][A-Za-z0-9-]{5,17}\b",
        r"\1[redacted]", out)
    # A VAT registration number is the same labelled tax
    # identifier as the UTR above and leaked in every form.
    out = re.sub(
        r"(?i)\b(vat[\s_-]*(?:number|no\.?|id)?"
        r"\s*(?:is\s+|[:=#]\s*))(?:GB\s?)?\d{9}\b",
        r"\1[redacted]", out)
    # A bare "acct:"/"a/c:" with the eight digits is the
    # account number without the "no" the pattern above
    # requires.
    out = re.sub(
        r"(?i)\b((?:acct|a/c)\s*[:=#]\s*)\d{8}\b",
        r"\1[redacted]", out)
    # A labelled home address and postcode are identity
    # data; a digit must start the address so "address:
    # the issue" prose stays readable.
    out = re.sub(
        # "address is 84 ..." leaked beside "home
        # address: ..."; the digit gate keeps prose.
        r"(?i)\b((?:home[\s_-]*)?address"
        r"\s*(?:is\s+|[:=#]\s*))"
        r"\d[^\r\n]+",
        r"\1[redacted]", out)
    out = re.sub(
        r"(?i)\b((?:postcode|post[\s_-]*code|zip[\s_-]*code)"
        r"\s*[:=#]?\s*)"
        r"(?:[A-Za-z]{1,2}\d[A-Za-z\d]?\s*\d[A-Za-z]{2}"
        r"|\d{5}(?:-\d{4})?)\b",
        r"\1[redacted]", out)
    # A bare UK mobile is personal data with a distinctive
    # shape: 07xxx, +44 7xxx and 0044 forms leaked beside
    # the labelled phone number.
    out = re.sub(
        r"(?<!\d)(?:\+44\s?|0044\s?|\(?0)7\d{3}\)?"
        r"[ -]?\d{3}[ -]?\d{3}\b",
        "[redacted]", out)
    # A bare UK landline is the same personal data:
    # "(020) 7946 0958", "020 7946 0958" and "+44 20 7946
    # 0958" leaked beside the mobile forms, as did the
    # dashed North American shape. The grouped shape is
    # the gate; a bare digit run stays an order id.
    out = re.sub(
        r"(?<!\d)(?:(?:\+44|0044)[ -]?\(?0?|\(0)"
        r"(?:20|1\d{2,3}|2\d|3\d{2,3})\)?[ -]?\d{3,4}"
        r"[ -]\d{4}\b",
        "[redacted]", out)
    out = re.sub(
        r"(?<!\d)(?:\+1[ .-]?)?(?:\(\d{3}\)[ .-]?|\d{3}[ .-])"
        r"\d{3}[ .-]\d{4}\b",
        "[redacted]", out)
    return out



_BRACKET_SECRET = re.compile(
    # ENV['PASSWORD'] = '...' and os.environ["API_KEY"] =
    # "..." put the quoted key inside brackets, where the
    # quoted-key pattern cannot reach it.
    r"""(\[\s*["'][A-Za-z0-9_-]{0,64}(?:api[_-]?key|access[_-]?key|"""
    r"""private[_-]?key|secret|token|password|passwd|pwd|"""
    r"""credentials?|auth|session|cookie|passphrase|"""
    r"""passcode|totp)[A-Za-z0-9_-]{0,64}["']\s*\]\s*[:=]\s*)"""
    r"""(?:'[^'\r\n]*'|"[^"\r\n]*"|\S+)""", re.I)
_DIGEST_RESPONSE = re.compile(
    # A bare Digest challenge response is the credential
    # hash; only the Authorization: header form redacted.
    r"(?i)(\bDigest\b[^\r\n]{0,512}?\bresponse\s*=\s*)"
    r"""(?:"[^"]*"|'[^']*'|[^\s,]+)""")
# A quoted key with an unquoted value is the same assignment
# as the quoted-value form: "password"=hunter, 'api_key':
# hunter and `password`=hunter all leaked whole, because the
# quoted-secret pattern wanted quotes round the value and
# the key=value pattern wanted the separator straight after
# the key name. The short names are whole segments only, so
# "author"=tehj stays prose. A container is not the
# value: {"credentials": {"password": "hunter2"}}
# consumed {"password": as the credentials value and
# left the password standing; the inner key redacts
# its own value once the container is left alone.
_QUOTED_KEY_VALUE = re.compile(
    r"""(?i)(["'`](?:[A-Za-z0-9_-]{0,64}"""
    r"""(?:api[_-]?key|access[_-]?key|private[_-]?key|"""
    r"""password(?!less)|passwd|passphrase|passcode|"""
    r"""secret(?!ary|ariat)|"""
    r"""token(?!ism|ised|ized|ising|izing)|credential|pwd|"""
    r"""totp)[A-Za-z0-9_-]{0,64}|"""
    r"""(?:[A-Za-z0-9]+[_-])?(?:auth|session|cookie|otp|"""
    r"""pin|cvv)(?:[_-][A-Za-z0-9]+)?)["'`]\s*[:=]\s*)"""
    r"""(?![\"']|\{|\[\s*\{)[^\s,}\]]+""")
# A fat arrow is an assignment too: password => hunter
# redacted the ">" as the value and left the password
# standing after it. Quoted keys/values ride the same
# pattern; passwordless/secretary/status stay prose.
# The thin and Unicode arrows are the same assignment in
# a note ("password -> hunter2", "api_key → hunter2",
# "secret key -> hunter2") and leaked whole beside the
# fat-arrow form. The double, heavy and maps-to arrows
# ("password ⇒ hunter2", "password ➔ hunter2") and the
# long thin arrow "password ->> hunter2" (which redacted
# a ">" as the value) leaked beside the plain arrow.
_FAT_ARROW_SECRET = re.compile(
    r"""(?i)((?<![A-Za-z0-9_-])(?:["'`]?)(?:[A-Za-z0-9_-]{0,64}"""
    r"""(?:api[_-]?key|access[_-]?key|private[_-]?key|"""
    r"""password(?!less)|passwd|passphrase|passcode|"""
    r"""secret(?!ary|ariat)|"""
    r"""token(?!ism|ised|ized|ising|izing)|credential|pwd|"""
    r"""totp)[A-Za-z0-9_-]{0,64}|"""
    r"""(?:api|access|private|secret) key|client secret|"""
    r"""(?:[A-Za-z0-9]+[_-])?(?:auth|session|cookie|otp|"""
    r"""pin|cvv)(?:[_-][A-Za-z0-9]+)?)(?:["'`]?)"""
    r"""\s*(?:=>|-->|->>|->|→|⇒|⟹|➔|➜|↦|⇨)\s*)"""
    # A scheme word is not the value: "auth -> Bearer
    # hunter2" redacted "Bearer" and left the token.
    # A container is not the value either: "auth =>
    # {token => hunter2}" consumed {token the same way.
    r"""(?:(?i:bearer|basic|token)\s+)?"""
    r"""(?:'[^'\r\n]*'|"[^"\r\n]*"|(?!\{|\[\s*\{)[^\s,}\]]+)""")


def _redact_password_inputs(text: str) -> str:
    """<input type="password" value="..."> carries the
    password in its value attribute; the element name
    says nothing and the type/name attribute is the label.
    Attribute order varies, so read the whole tag. The
    appSettings and meta spellings are the same label in
    another attribute: <add key="Password" value="..."/>
    and <meta name="api-key" content="..."> leaked whole
    beside the input form."""
    def fix(match):
        tag = match.group(0)
        if not re.search(
                r"""\b(?:type|name|id|key)\s*=\s*["']?[^\s"'>]*"""
                r"""(?:password|passwd|pwd|secret|token|"""
                r"""api[_-]?key|access[_-]?key|private[_-]?key|"""
                r"""credential|auth|session|cookie|passphrase|"""
                r"""passcode|totp|otp|pin|cvv)""",
                tag, re.I):
            return tag
        return re.sub(
            r"""(\b(?:value|content)\s*=\s*)"""
            r"""(?:"[^"]*"|'[^']*'|[^\s>]+)""",
            r"\1[redacted]", tag, flags=re.I)

    return re.sub(r"<[A-Za-z][^>]{0,4000}>", fix, text, flags=re.I)


def redact(text: str) -> str:
    """Strip likely secrets and email addresses from recorded text.

    Best effort, not a guarantee: it covers common key shapes, but a
    secret with no recognisable label can still slip through, so do
    not paste credentials into a receipt in the first place.
    """
    # A zero-width separator between label and value is
    # the same paste: stripping it first joined
    # "password<ZWSP>hunter2secret" into one word no
    # pattern read. Turn it into the space it renders
    # as, credential-gated, before the strip below.
    # The joiner spellings are the same separator:
    # "password<ZWJ>hunter2secret" and
    # "session<ZWSP>abc123secret" joined label and
    # value into one word no pattern read, beside the
    # ZWSP/BOM forms above. Credential-gated, so a
    # joiner inside ordinary text stays.
    text = re.sub(
        r"(?i)\b(password|passwd|passphrase|passcode|"
        r"secret|token|credentials?|session|cookie|jwt|"
        r"api[ _-]?key|access[ _-]?key|private[ _-]?key)"
        r"[\u200b\u200c\u200d\ufeff\u2060-\u2064"
        r"\u00ad\u180e]+"
        r"(?=[\"']?(?:\S{0,128}?\d|\S{10,}|"
        r"(?-i:\S{0,128}?[A-Z]\S{0,128}?[a-z]|"
        r"\S{0,128}?[a-z]\S{0,128}?[A-Z])))",
        r"\1 ", text)
    # Invisible characters first: a zero-width space inside
    # "pass<ZWSP>word=" hid the key name from every pattern
    # below while the secret stayed readable once the
    # invisible character was stripped by a reader. Bidi
    # controls and tag characters are the same trick. The
    # joiners (200C/200D) stay — emoji and Persian text use
    # them legitimately.
    text = "".join(
        char for char in text
        if ord(char) not in (0x200B, 0x200E, 0x200F, 0x00AD,
                             0x180E, 0xFEFF)
        and not 0x2060 <= ord(char) <= 0x2064
        and not 0x202A <= ord(char) <= 0x202E
        and not 0x2066 <= ord(char) <= 0x2069
        and not 0xE0000 <= ord(char) <= 0xE007F)
    # A lookalike letter, joiner or combining mark inside a
    # key name is the same trick with visible ink:
    # "pаssword=" (Cyrillic а), "password<ZWJ>=" and
    # "pass<combining acute>word=" hid the key from every
    # pattern. Fold a key-shaped token only when its folded
    # form names a secret, so ordinary accented keys and
    # Persian joiners elsewhere stay as written.
    # A key name spelled out letter by letter, or in
    # leetspeak, is the same label to a reader:
    # "p a s s w o r d = hunter2", "p.a.s.s.w.o.r.d:" and
    # "p@55w0rd=hunter2" leaked whole beside the plain
    # spelling. Fold the label only; the value patterns
    # below still decide what follows it, so "p@ssword
    # reset" stays prose.
    def _spaced(word):
        return r"[ ._-]".join(word)

    text = re.sub(
        r"(?i)\b(?:" + "|".join(
            _spaced(word) for word in
            ("password", "passwd", "token", "secret"))
        + r")\b",
        lambda m: re.sub(r"[ ._-]", "", m.group(0)).lower(),
        text)
    # The split label is the same label: "pass_word=",
    # "pass-word:", "pass word =", "--pass-word value",
    # "<pass_word>...</pass_word>" and the pass_phrase /
    # pass_code twins leaked whole beside "password=",
    # because the spaced fold above needs a separator
    # between every letter. Fold only where a separator,
    # tag or flag shows it is a label, not prose.
    text = re.sub(
        r"(?i)(?<![A-Za-z0-9_-])pass[_ -](word|phrase|code)"
        r"(?=[\"']?\s*[:=]|\s*>)",
        lambda m: "pass" + m.group(1).lower(), text)
    text = re.sub(
        r"(?i)(?<=--)([a-z0-9-]{0,64}?)pass-(word|phrase|code)\b",
        lambda m: m.group(1) + "pass" + m.group(2).lower(),
        text)
    # A dotted, slashed or Unicode-dash compound label is
    # the same key: "api.key:", "private/key:" and
    # "api\u2011key:" (non-breaking hyphen) leaked whole
    # beside "api_key:", because only [_-] joined the
    # halves and a bare "key" names no secret on its own.
    # Fold only where an assignment follows, so a path or
    # a sentence naming the file stays prose.
    # The fullwidth, small-form and dot-leader spellings
    # of those joiners are the same key again:
    # "api\uff3fkey:", "api\uff0ekey:", "api\uff0fkey:",
    # "api\u2022key:" and a tab-joined "api\tkey:" leaked
    # whole beside the plain dotted form.
    text = re.sub(
        r"(?i)(?<![A-Za-z0-9_-])(api|access|private|client|"
        r"signing|encryption|decryption|master|session|"
        r"shared|consumer|app|application|deploy|ssh|auth|"
        r"server|product|serial|subscription|registration|"
        r"licen[cs]e|activation|preshared|account)"
        r"[./\t\u00b7\u2022\u2024\u2010-\u2014\u2017"
        r"\u2212\u02cd\u2044\u2215\u29f5\u29f8\u3002"
        r"\u301c\ufe52\ufe63\uff0d\uff0e\uff0f\uff3c"
        r"\uff3f\uff5c\uff5e\uff61](key)"
        r"(?=[\"']?\s*[:=])",
        lambda m: m.group(1).lower() + "_" + m.group(2).lower(),
        text)
    # A single-word label split by the same joiners is the
    # same key again: "pass.word:", "pass/word:",
    # "tok.en:" and "sec.ret:" leaked whole beside the
    # compound "api.key:" above, because only the halves
    # of a compound label were folded. Fold only where an
    # assignment follows and the joined word names a
    # secret, so "the pass.word file" and "example.com:
    # 8080" stay prose.
    def _joined_label(match):
        joined = re.sub(
            r"[./\\\t\u00b7\u2022\u2024\u2010-\u2014\u2017"
            r"\u2212\u02cd\u2044\u2215\u29f5\u29f8\u3002"
            r"\u301c\ufe52\ufe63\uff0d\uff0e\uff0f\uff3c"
            r"\uff3f\uff5c\uff5e\uff61]", "",
            match.group(0)).lower()
        return joined if joined in (
            "password", "passwd", "passphrase", "passcode",
            "token", "secret", "credential", "credentials",
            "session", "cookie", "bearer", "signature",
            "assertion") else match.group(0)

    text = re.sub(
        r"(?i)(?<![A-Za-z0-9_-])[a-z]{2,16}"
        r"(?:[./\\\t\u00b7\u2022\u2024\u2010-\u2014\u2017"
        r"\u2212\u02cd\u2044\u2215\u29f5\u29f8\u3002"
        r"\u301c\ufe52\ufe63\uff0d\uff0e\uff0f\uff3c"
        r"\uff3f\uff5c\uff5e\uff61][a-z]{2,16})+"
        r"(?=[\"']?\s*[:=])",
        _joined_label, text)
    # A markdown-emphasised label is the same label:
    # "**password**: hunter2", "*api key*: ..." and
    # "**token** = ..." leaked beside the plain forms.
    # Strikethrough and highlight are emphasis too:
    # "~~password~~: hunter2" leaked, and
    # "==password== hunter2" redacted an "=" as the
    # value and left the password standing after it.
    # The colon inside the emphasis is the same label
    # again: "_password:_ hunter2secret" and
    # "__api key:__ hunter2secret" leaked whole, because
    # the fold below wanted the colon after the closing
    # marker and the underscore killed the word boundary
    # the passphrase pattern anchors on. Fold only where
    # the next token looks like a credential, so
    # "_password:_ reset flow" stays prose.
    # Gate on a label word being present at all: an
    # underscore soup retried the label scan at every
    # underscore and took a second over 20,000 chars.
    _has_label = any(word in text.lower() for word in (
        "password", "passwd", "passphrase", "passcode",
        "api", "access", "private", "secret", "token",
        "credential"))
    text = re.sub(
        r"(?i)(\*{1,2}|_{1,2}|~~|==)"
        r"([A-Za-z0-9_ -]{0,64}(?:password|passwd|passphrase|"
        r"passcode|api[_ -]?key|access[_ -]?key|"
        r"private[_ -]?key|secret|token|credentials?))"
        r"([:=])\1(?=\s+(?:\S{0,128}?\d|\S{10,}|"
        r"(?-i:\S{0,128}?[A-Z]\S{0,128}?[a-z]|\S{0,128}?[a-z]\S{0,128}?[A-Z]))"
        r"(?:\s|$))",
        lambda m: m.group(2) + m.group(3), text) \
        if _has_label else text
    text = re.sub(
        r"(?i)(\*{1,2}|_{1,2}|~~|==)"
        r"([A-Za-z0-9_ -]{0,64}(?:password|passwd|passphrase|"
        r"passcode|api[_ -]?key|access[_ -]?key|"
        r"private[_ -]?key|secret|token|credentials?))"
        r"\1(?=\s*[:=])",
        lambda m: m.group(2), text) \
        if _has_label else text
    # A comparison is the same paste with a second equals:
    # "password == hunter2secret" redacted the second "="
    # as the value and left the password standing after
    # it, and "token != hunter2secret" / "api_key ===
    # hunter2secret" leaked whole beside the assignment.
    # Fold the operator to "=" only where the value looks
    # like a credential, so "token == expired" and
    # "password >= 8 characters" stay prose.
    text = re.sub(
        r"(?i)(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{0,64}"
        r"(?:password|passwd|passphrase|passcode|"
        r"api[_-]?key|access[_-]?key|private[_-]?key|"
        r"secret|token|credentials?|pin|cvv2?|otp|pw)"
        r"[A-Za-z0-9_-]{0,64})\s*(?:===?|!==?|>=|<=|<>|=\s+=)"
        r"\s*(?=[\"']?\S{4,256}(?:\s|$))"
        r"(?=[\"']?(?:\S{0,128}?\d|\S{10,}|"
        r"(?-i:\S{0,128}?[A-Z]\S{0,128}?[a-z]|\S{0,128}?[a-z]\S{0,128}?[A-Z])))",
        r"\1 = ", text)
    # The reversed sentence names the value first:
    # "hunter2secret is the password" and the backticked
    # spelling leaked whole beside "the password is
    # hunter2secret", and the possessive and key-label
    # forms ("is my password", "is the api key") beside
    # that. Credential-gated, so "security is
    # the password policy" stays prose. The value must
    # start a word (after whitespace, a quote or an
    # opening bracket): retrying the lookaheads at every
    # offset inside one long token was quadratic, and a
    # 20,000-character summary of "=" or "a=" took tens
    # of seconds to redact, so verify() on an untrusted
    # ledger could hang CI. The verb gate skips the scan
    # entirely when no reversed sentence can be present.
    if re.search(r"(?i)\b(?:is|was)\b", text):
        text = re.sub(
            r"(?i)(?<![^\s\"'`(\[{])[\"'`]?"
            r"(?=\S{4,256}[\"'`]?\s+(?:is|was)\s+"
            r"(?:the|my|your|our|his|her|their|a|an)\s+"
            r"(?:password|passwd|passphrase|passcode|secret|"
            r"token|api[ _-]?key|access[ _-]?key|"
            r"private[ _-]?key|session[ _-]?id|credentials?)\b)"
            r"(?=[\"'`]?(?:\S{0,128}?\d|\S{10,}|"
            r"(?-i:\S{0,128}?[A-Z]\S{0,128}?[a-z]|"
            r"\S{0,128}?[a-z]\S{0,128}?[A-Z])))"
            r"\S+?(?=[\"'`]?\s+(?:is|was)\s+"
            r"(?:the|my|your|our|his|her|their|a|an)\s+"
            r"(?:password|passwd|passphrase|passcode|secret|"
            r"token|api[ _-]?key|access[ _-]?key|"
            r"private[ _-]?key|session[ _-]?id|credentials?)\b)",
            "[redacted]", text)
    # The parenthetical reversed form names the value
    # first too: "hunter2secret (my password)" leaked
    # whole beside "hunter2secret is my password".
    # Credential-gated, so "security (my password
    # policy)" stays prose. Same word-start anchor and
    # presence gate as the reversed sentence above: a
    # long bracket run with no "(" scanned quadratically.
    if "(" in text:
        text = re.sub(
            r"(?i)(?<![^\s\"'`(\[{])[\"'`]?"
            r"(?=\S{4,256}[\"'`]?\s*\(\s*"
            r"(?:the|my|your|our|his|her|their|a|an)\s+"
            r"(?:password|passwd|passphrase|passcode|secret|"
            r"token|api[ _-]?key|access[ _-]?key|"
            r"private[ _-]?key|session[ _-]?id|credentials?)"
            r"\s*\))"
            r"(?=[\"'`]?(?:\S{0,128}?\d|\S{10,}|"
            r"(?-i:\S{0,128}?[A-Z]\S{0,128}?[a-z]|"
            r"\S{0,128}?[a-z]\S{0,128}?[A-Z])))"
            r"\S+?(?=[\"'`]?\s*\(\s*"
            r"(?:the|my|your|our|his|her|their|a|an)\s+"
            r"(?:password|passwd|passphrase|passcode|secret|"
            r"token|api[ _-]?key|access[ _-]?key|"
            r"private[ _-]?key|session[ _-]?id|credentials?)"
            r"\s*\))",
            "[redacted]", text)
    # "session id: hunter2secret" leaked beside the
    # session_id= form, "password;hunter2secret" and
    # "password|hunter2secret" beside their spaced
    # twins, "password (is) hunter2secret" beside the
    # plain verb, and a bare "Authorization
    # hunter2secret" / "creds hunter2secret" / "login
    # hunter2secret" / "pass hunter2secret" beside
    # their colon forms. Fold each to the assignment
    # the patterns below read, credential-gated (digit
    # or mixed case for the bare labels, so "login
    # registry.example.com" and "pass the word" stay
    # prose).
    _cred = (r"(?=[\"']?(?:\S{0,128}?\d|\S{10,}|"
             r"(?-i:\S{0,128}?[A-Z]\S{0,128}?[a-z]|"
             r"\S{0,128}?[a-z]\S{0,128}?[A-Z])))")
    _cred_strict = (r"(?=[\"']?(?:\S{0,128}?\d|"
                    r"(?-i:\S{0,128}?[A-Z]\S{0,128}?[a-z]|"
                    r"\S{0,128}?[a-z]\S{0,128}?[A-Z])))")
    text = re.sub(
        r"(?i)\bsession[ _-]id\s*[:=]?\s*" + _cred,
        "session_id=", text)
    # The backslash of an encoded separator is not a
    # separator itself: "password\u003a hunter2secret"
    # folded at the "\" and redacted "u003a" as the
    # value, leaving the password standing after it.
    # The encoded-separator fold below reads it whole.
    # The fullwidth and broken bars are the pipe typed in
    # another script: "password\uff5chunter2secret" leaked
    # beside "password|hunter2secret".
    text = re.sub(
        r"(?i)\b(password|passwd|passphrase|passcode|"
        r"secret|token)\s*(?:[;|\uff5c\u00a6]"
        r"|\\(?![uxU][0-9a-fA-F{]))"
        r"\s*" + _cred,
        r"\1=", text)
    # The comma spelling is the same paste in a CSV row
    # or a note ("password,hunter2secret"): it leaked
    # whole beside the semicolon form. Strict gate, so
    # "password, token rotation and secret sharing"
    # stays prose.
    text = re.sub(
        r"(?i)\b(password|passwd|passphrase|passcode|"
        r"secret|token)\s*,\s*" + _cred_strict,
        r"\1=", text)
    # A bracketed label is the same note heading:
    # "[password] hunter2secret", "(password) ..." and
    # "{token} ..." leaked whole beside the plain label,
    # as did the exotic spaced separators and the
    # percent-encoded space ("password ~ hunter2secret",
    # "password%20hunter2secret"). Strict gate, so
    # "(password) reset flow", "password & token
    # rotation" and "secret * santa list" stay prose.
    text = re.sub(
        r"(?i)[\[({]\s*(password|passwd|passphrase|"
        r"passcode|secret|token|api[ _-]?key|"
        r"access[ _-]?key|private[ _-]?key|credentials?)"
        r"\s*[\])}]\s*[:=]?\s*" + _cred_strict,
        r"\1=", text)
    # The % or & opening an encoded separator is not an
    # exotic separator either: "password%3A hunter2secret"
    # and "password&#58; hunter2secret" folded at the
    # %/& and redacted "3A"/"#58;" as the value, leaving
    # the password after it. A bare % or & still folds.
    text = re.sub(
        r"(?i)\b(password|passwd|passphrase|passcode|"
        r"secret|token)(?:\s*(?:[~#*+!?^]"
        r"|&(?!(?:#|[a-z]+;))"
        r"|%(?![0-9a-f]{2}))\s*|%20)"
        + _cred_strict,
        r"\1=", text)
    text = re.sub(
        r"(?i)\b(password|passwd|passphrase|passcode|"
        r"secret|token)\s*\(\s*(?:is|was)\s*\)\s*"
        + _cred,
        r"\1 is ", text)
    # Compound assignment and the R arrows are the same
    # assignment: "password ?= hunter2secret",
    # "token ||= ..." and "token <- ..." leaked whole
    # beside "password = ...". Credential-gated, so
    # "token <- expired session" stays prose.
    text = re.sub(
        r"(?i)\b(password|passwd|passphrase|passcode|"
        r"secret|token|api[ _-]?key|access[ _-]?key|"
        r"private[ _-]?key|credentials?)"
        r"\s*(?:\?\?=|\|\|=|\+=|\?=|\.=|<<-|<-)\s*"
        + _cred,
        r"\1=", text)
    # A quoted label with a bare space value is the same
    # note paste as the backticked form: "'password'
    # hunter2secret" leaked whole. Strict gate, so
    # "'password' reset flow" stays prose.
    text = re.sub(
        r"(?i)[\'\"](password|passwd|passphrase|passcode|"
        r"secret|token|api[ _-]?key|access[ _-]?key|"
        r"private[ _-]?key|credentials?)[\'\"]\s+"
        + _cred_strict,
        r"\1=", text)
    # A full stop is the same separator typed as a pause
    # beside the ellipsis: "password. hunter2secret"
    # leaked whole. Digit-gated, so "password. Reset
    # flow follows" stays prose.
    text = re.sub(
        r"(?i)\b(password|passwd|passphrase|passcode|"
        r"secret|token)\.\s+"
        r"(?=[\"']?\S{0,128}?\d)",
        r"\1=", text)
    # The small-form and ratio colons and the defined-as
    # equals are the same separator in another script:
    # "password\ufe55hunter2secret" and the \u2236/\ufe66/
    # \u2254 spellings leaked beside the fullwidth forms.
    # The modifier, presentation and vertical colons
    # (\u02f8, \u02d0, \ua789, \ufe13, \u205d) and the
    # Armenian, Ethiopic and Mongolian colon forms are
    # the same separator again.
    text = re.sub(
        r"(?i)\b(password|passwd|passphrase|passcode|"
        r"secret|token|api[ _-]?key|access[ _-]?key|"
        r"private[ _-]?key|credentials?)"
        r"\s*[\ufe55\u2236\ufe66\u2254\u02f8\u02d0"
        r"\ua789\ufe13\u205d\u0589\u1361\u1804]\s*"
        + _cred,
        r"\1=", text)
    # The owner between label and colon is the same
    # paste: "password for admin: hunter2secret" and
    # "password (admin): ..." leaked whole beside
    # "admin password: ...". Credential-gated, so the
    # reset-instructions prose stays readable.
    text = re.sub(
        r"(?i)\b(password|passwd|passphrase|passcode|"
        r"secret|token|api[ _-]?key|access[ _-]?key|"
        r"private[ _-]?key|credentials?)"
        r"(?:\s+(?:for|to)\s+[\w.-]{1,40}"
        r"|\s*\([\w .-]{1,40}\))\s*[:=]\s*"
        + _cred,
        r"\1=", text)
    # The reversed sentence with no article, label
    # closing the clause: "hunter2secret is password"
    # and "hunter2secret (password)" leaked whole beside
    # the "is my password" form. The clause-end gate
    # keeps "reset is password policy" prose.
    if re.search(r"(?i)\b(?:is|was)\b", text):
        text = re.sub(
            r"(?i)(?<![^\s\"'`(\[{])[\"'`]?"
            r"(?=\S{4,256}[\"'`]?\s+(?:is|was)\s+"
            r"(?:password|passwd|passphrase|passcode|secret|"
            r"token|api[ _-]?key|access[ _-]?key|"
            r"private[ _-]?key|credentials?)"
            r"\s*(?:[.!?,;:]|$))"
            r"(?=[\"'`]?(?:\S{0,128}?\d|\S{10,}|"
            r"(?-i:\S{0,128}?[A-Z]\S{0,128}?[a-z]|"
            r"\S{0,128}?[a-z]\S{0,128}?[A-Z])))"
            r"\S+?(?=[\"'`]?\s+(?:is|was)\s+"
            r"(?:password|passwd|passphrase|passcode|secret|"
            r"token|api[ _-]?key|access[ _-]?key|"
            r"private[ _-]?key|credentials?)"
            r"\s*(?:[.!?,;:]|$))",
            "[redacted]", text, flags=re.M)
    if "(" in text:
        text = re.sub(
            r"(?i)(?<![^\s\"'`(\[{])[\"'`]?"
            r"(?=\S{4,256}[\"'`]?\s*\(\s*"
            r"(?:password|passwd|passphrase|passcode|secret|"
            r"token|api[ _-]?key|access[ _-]?key|"
            r"private[ _-]?key|credentials?)\s*\))"
            r"(?=[\"'`]?(?:\S{0,128}?\d|\S{10,}|"
            r"(?-i:\S{0,128}?[A-Z]\S{0,128}?[a-z]|"
            r"\S{0,128}?[a-z]\S{0,128}?[A-Z])))"
            r"\S+?(?=[\"'`]?\s*\(\s*"
            r"(?:password|passwd|passphrase|passcode|secret|"
            r"token|api[ _-]?key|access[ _-]?key|"
            r"private[ _-]?key|credentials?)\s*\))",
            "[redacted]", text)
    text = re.sub(
        r"(?i)\bauthorization\s+"
        r"(?!(?:bearer|basic|token|digest|negotiate|"
        r"ntlm)\b)" + _cred_strict,
        "authorization: ", text)
    text = re.sub(
        r"(?i)\bcreds\s+" + _cred_strict
        + r"(?![\w.-]*\.[a-z]{2,}\b)",
        "creds credentials=", text)
    text = re.sub(
        r"(?i)\b(?:login|pass)\s+" + _cred_strict
        + r"(?![\w.-]*\.[a-z]{2,}\b)",
        "login password=", text)
    # The same paste with other separators and bare
    # labels: "password — hunter2secret" (em/en dash),
    # "password(hunter2secret)", "password.: hunter2"
    # and a bare "session abc123secret" / "cookie
    # abc123secret" / "jwt abc123secret" leaked whole
    # beside their colon forms, and "token was
    # hunter2secret" beside "token is ...".
    # Credential-gated, so "session expired", "cookie
    # policy", "jwt expiry" and "token was expired"
    # stay prose.
    _labels = (r"(password|passwd|passphrase|passcode|"
               r"secret|token|api[ _-]?key|"
               r"access[ _-]?key|private[ _-]?key|"
               r"credentials?)")
    # The minus sign, bullet and middot are the same
    # separator typed another way ("password \u2212
    # hunter2secret", "token \u2022 hunter2secret"):
    # each leaked whole beside the em/en dash.
    text = re.sub(
        r"(?i)\b" + _labels
        + r"\s*[\u2014\u2013\u2212\u2022\u00b7]\s*"
        + _cred, r"\1=", text)
    text = re.sub(
        r"(?i)\b" + _labels + r"\(" + _cred,
        r"\1=", text)
    text = re.sub(
        r"(?i)\b" + _labels + r"\.\s*[:=]\s*"
        + _cred, r"\1=", text)
    text = re.sub(
        r"(?i)\b" + _labels + r"\s+was\s+" + _cred,
        r"\1=", text)
    text = re.sub(
        r"(?i)\bsession\s+" + _cred_strict
        + r"(?![\w.-]*\.[a-z]{2,}\b)",
        "session_id=", text)
    text = re.sub(
        r"(?i)\bcookie\s+" + _cred_strict
        + r"(?![\w.-]*\.[a-z]{2,}\b)",
        "cookie=", text)
    text = re.sub(
        r"(?i)\bjwt\s+" + _cred_strict
        + r"(?![\w.-]*\.[a-z]{2,}\b)",
        "token=", text)
    # The emphasised (or backticked) label with a bare
    # space value is the same paste: "**Password**
    # hunter2secret", "*api key* abc123" and "`token`
    # abc123" leaked beside the plain "password hunter2"
    # form, because the fold above wanted a colon or
    # equals. Fold only where the next token looks like
    # a credential, so "**password** reset flow" and
    # "`token` expiry" stay prose.
    text = re.sub(
        r"(?i)(\*{1,2}|_{1,2}|~~|==|`)"
        r"([A-Za-z0-9_ -]{0,64}(?:password|passwd|passphrase|"
        r"passcode|api[_ -]?key|access[_ -]?key|"
        r"private[_ -]?key|secret|token|credentials?))"
        r"\1(?=\s+(?!--)(?:\S{0,128}?\d|\S{10,}|"
        r"(?-i:\S{0,128}?[A-Z]\S{0,128}?[a-z]|\S{0,128}?[a-z]\S{0,128}?[A-Z]))"
        r"(?:\s|$))",
        lambda m: m.group(2), text) \
        if _has_label else text
    # At least one leet character: the plain spellings
    # are already read below, and folding a plain
    # "SECRET" lowercased it out of the case-sensitive
    # AGE-SECRET-KEY shape.
    text = re.sub(
        r"(?i)\b(?:p@ssword|passw0rd|p@55w0rd|p455w0rd"
        r"|p@55word|pa55word)\b"
        r"|\b(?:t0ken|tok3n|t0k3n)\b"
        r"|\b(?:s3cret|secr3t|s3cr3t)\b",
        lambda m: {"p": "password", "t": "token",
                   "s": "secret"}[m.group(0)[0].lower()],
        text)
    confusables = {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
        "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
        "һ": "h", "ο": "o", "α": "a", "ε": "e", "ι": "i",
        "κ": "k", "ν": "v", "ρ": "p", "τ": "t", "υ": "u",
        "χ": "x", "А": "A", "В": "B", "Е": "E", "К": "K",
        "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
        "Т": "T", "Х": "X",
    }

    # A precomposed accent is the same lookalike again:
    # "pàssword=", "tòken=" and "passwørd=" leaked whole
    # beside their combining-accent twins, because NFKC
    # keeps à whole while the combining mark was stripped
    # above. Fold accents only where the result names a
    # secret, so "café:" stays as written.
    def _deaccent(folded):
        import unicodedata as _unicodedata

        folded = "".join(
            {"ø": "o", "Ø": "O", "æ": "ae", "Æ": "AE",
             "ß": "ss", "đ": "d", "Đ": "D", "ł": "l",
             "Ł": "L", "þ": "th", "Þ": "TH", "ð": "d",
             "Ð": "D", "œ": "oe", "Œ": "OE", "ŋ": "n",
             "ħ": "h", "ŧ": "t", "ı": "i"}.get(char, char)
            for char in folded)
        return "".join(
            char for char in _unicodedata.normalize(
                "NFKD", folded)
            if not 0x0300 <= ord(char) <= 0x036F)

    # The short names fold as whole segments (or camel
    # compounds) only: as substrings, a lookalike "author"
    # or "secretary" folded into plain prose spelling and
    # changed under the reader.
    def _names_secret(folded):
        return re.search(
            r"(?i)password(?!less)|passwd|passphrase|"
            r"passcode|secret(?!ary|ariat)|"
            r"token(?!ism|ised|ized|ising|izing)|"
            r"api[_-]?key|access[_-]?key|private[_-]?key|"
            r"credential|(?:^|[_-])(?:auth|session|cookie|"
            r"otp|pin|cvv)(?:[_-]|$)",
            folded) is not None or re.search(
            r"(?i:auth|session|cookie|otp|pin|cvv)"
            r"(?=[A-Z])", folded) is not None

    def _fold_key(match):
        token = match.group(0)
        # NFKC folds the compatibility spellings a reader
        # sees as the same key: mathematical bold, monospace,
        # circled and super/subscript letters all leaked
        # whole beside the fullwidth form. Variation
        # selectors, the Arabic letter mark, Mongolian and
        # Khmer invisible vowels and Hangul fillers inside
        # the key are the zero-width trick with other code
        # points.
        import unicodedata as _unicodedata

        folded = _deaccent(_unicodedata.normalize(
            "NFKC", "".join(
                confusables.get(char, char) for char in token
                if not 0x0300 <= ord(char) <= 0x036F
                and not 0xFE00 <= ord(char) <= 0xFE0F
                and not 0x180B <= ord(char) <= 0x180D
                and ord(char) not in (
                    0x200C, 0x200D, 0x061C, 0x17B4, 0x17B5,
                    0x115F, 0x1160, 0x3164, 0xFFA0))))
        if _names_secret(folded):
            return folded
        return token

    text = re.sub(
        r"(?<![\w\u0300-\u036F-])[^\W\d_]"
        r"[\w\u0300-\u036F\u200C\u200D\uFE00-\uFE0F"
        r"\u061C\u180B-\u180D\u17B4\u17B5\u115F\u1160"
        r"\u3164\uFFA0-]*"
        r"(?=[\"']?\s*[:=])",
        _fold_key, text)
    # An escaped key is the same key: {"\u0070assword": ...}
    # and {'\x70assword': ...} hid the name from every
    # pattern while any JSON/Python reader decoded it.
    # Decode escapes in a quoted key only when the decoded
    # key names a secret, so other escaped keys stay as
    # written.
    # The other string escapes are the same key again:
    # Python's \U00000070, JavaScript's \u{70} and the
    # octal \160 hid the name beside \u0070/\x70.
    def _decode_escapes(body):
        def _char(match):
            digits = next(g for g in match.groups() if g)
            base = 8 if match.group(5) else 16
            try:
                return chr(int(digits, base))
            except (ValueError, OverflowError):
                return match.group(0)

        return re.sub(
            r"\\u\{([0-9a-fA-F]{1,6})\}"
            r"|\\U([0-9a-fA-F]{8})|\\u([0-9a-fA-F]{4})"
            r"|\\x([0-9a-fA-F]{2})|\\([0-7]{3})",
            _char, body)

    def _fold_escaped_key(match):
        quote, body = match.group(1), match.group(2)
        decoded = _deaccent(_decode_escapes(body))
        if _names_secret(decoded):
            return quote + decoded + quote
        return match.group(0)

    text = re.sub(
        r"""(["'])((?:\\u\{[0-9a-fA-F]{1,6}\}"""
        r"""|\\U[0-9a-fA-F]{8}|\\u[0-9a-fA-F]{4}"""
        r"""|\\x[0-9a-fA-F]{2}|\\[0-7]{3}"""
        r"""|[^"'\\])+)\1(?=\s*[:=])""",
        _fold_escaped_key, text)
    # Fullwidth letters are the same key: a key written
    # in fullwidth Latin with a fullwidth equals leaked
    # whole while the separator-only fold read neither.
    # Fold a fullwidth token only when it names a secret.
    def _fold_fullwidth(match):
        token = match.group(0)
        folded = "".join(
            chr(ord(char) - 0xFEE0)
            if 0xFF01 <= ord(char) <= 0xFF5E else char
            for char in token)
        if _names_secret(folded):
            return folded
        return token

    text = re.sub(
        r"(?<![\uFF21-\uFF5A\uFF10-\uFF19_\uFF3F-])"
        r"[\uFF21-\uFF5A\uFF10-\uFF19_\uFF3F-]{1,128}"
        r"(?=[\uFF1D\uFF1A:=])",
        _fold_fullwidth, text)
    # An encoded key or separator is the same assignment:
    # "pass&#119;ord=", "&quot;password&quot;:",
    # "pass%77ord=" and "password%3D..." hid the key or the
    # separator from every pattern while any HTML/URL reader
    # decoded them. Fullwidth punctuation ("password\uff1d",
    # "password\uff1a") is the same trick in another script.
    # Decode only when the result names a secret, so encoded
    # prose elsewhere stays as written.
    import html as _html
    from urllib.parse import unquote as _unquote

    def _fold_encoded_key(match):
        token = match.group(0)
        # Twice-encoded is the same key to a reader that
        # decodes twice, as nested URLs and log lines do:
        # "pass%2577ord=" and "pass&#38;#119;ord=" leaked
        # whole beside their single-encoded twins. An
        # unquoted escaped key is the same key again:
        # "pass\u0077ord=" and "\x70assword=" hid the name
        # while any JSON/Python reader decoded it.
        import unicodedata as _unicodedata

        decoded = token
        for _ in range(2):
            decoded = _unicodedata.normalize(
                "NFKC", _decode_escapes(
                    _unquote(_html.unescape(decoded))))
        decoded = _deaccent(decoded)
        if _names_secret(decoded):
            return decoded
        return token

    # The separator can be encoded too, and then the key
    # fold above never fires because its lookahead wants a
    # literal : or =: "pass&#119;ord&#61;..." leaked whole
    # beside "pass&#119;ord=...". The twice-encoded forms
    # ("password%253D...", "password&#38;#61;...",
    # "password%26%2361%3B..."), a numeric entity with no
    # semicolon ("password&#61hunter", which an HTML
    # parser still reads as "="), and the \U/\u{}/octal
    # escapes leaked beside the single-encoded forms.
    _encoded_sep = (
        r"(?:%25(?:25)*3[da]|%3[da]"
        r"|(?:&#38;|&amp;|%26)"
        r"(?:#0*(?:61|58);|#x0*3[da];|equals;|colon;)"
        r"|%26%230*(?:61|58)%3b|%26%23x0*3[da]%3b"
        r"|&#0*(?:61|58);|&#x0*3[da];"
        r"|&#0*(?:61|58)(?![0-9;])"
        r"|&#x0*3[da](?![0-9a-f;])"
        r"|&(?:equals|colon);"
        r"|\\u\{0*3[da]\}|\\U0000003[da]"
        r"|\\u003[da]|\\x3[da]|\\0(?:75|72)"
        r"|\uff1d|\uff1a)")
    text = re.sub(
        r"(?<![\w&;#%\\{}-])[\w&;#%\\{}\u2460-\u24FF\u2070-\u209C"
        r"\u1D2C-\u1D6A-]+(?=\s*(?:[:=]|"
        + _encoded_sep + r"))",
        _fold_encoded_key, text, flags=re.I)
    # An entity/escape separator is the same assignment:
    # "password&#61;...", "password&equals;...",
    # "password\u003d...", "api_key\x3d..." and the quoted
    # '{"password"\u003a "..."}' all leaked verbatim beside
    # the percent/fullwidth spellings read above, while any
    # HTML/JSON reader decoded them.
    # The short names are whole segments only: as
    # substrings, "author%3Dtehj" folded to "author=tehj"
    # and encoded prose changed under the reader.
    text = re.sub(
        r"(?i)((?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]{0,64}"
        r"(?:password(?!less)|passwd|passphrase|passcode|"
        r"secret(?!ary|ariat)|"
        r"token(?!ism|ised|ized|ising|izing)|"
        r"api[_-]?key|access[_-]?key|private[_-]?key|"
        r"credential)[A-Za-z0-9_-]{0,64}|"
        r"(?:[A-Za-z0-9]+[_-])?(?:auth|session|cookie|otp|"
        r"pin|cvv)(?:[_-][A-Za-z0-9]+)?))([\"']?)"
        # Spaces around the encoded/fullwidth separator
        # are the same assignment: "password \uff1a
        # hunter2secret" leaked whole beside the
        # unspaced fullwidth form.
        + r"\s*" + _encoded_sep + r"\s*",
        r"\1\2=", text)
    # A YAML block scalar puts the secret on the following
    # indented lines: "password: >\n  hunter2" redacted the
    # ">" and left the password under it.
    def _block_scalar(match):
        header = re.sub(r"[>|][+-]?\d*[ \t]*\r?\n$",
                        "[redacted]\n", match.group(1))
        return header

    text = re.sub(
        r"(?im)^([ \t]*[A-Za-z0-9_-]{0,64}"
        r"(?:password|passwd|passphrase|secret|token|"
        r"api[_-]?key|access[_-]?key|private[_-]?key|"
        r"credential)[A-Za-z0-9_-]{0,64}\s*:\s*[>|][+-]?\d*"
        r"[ \t]*\r?\n)"
        r"([ \t]+)([^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*)",
        _block_scalar, text)
    # A secret key as a byte array (Solana-style) is spaced
    # after every comma: the key=value shape took "[12," and
    # left the remaining 63 bytes in the ledger.
    text = re.sub(
        r"(?i)((?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,64}(?:secret|private|seed|mnemonic)"
        r"[A-Za-z0-9_-]{0,64}\s*[:=]\s*)\[[0-9,\s]+\]",
        r"\1[redacted]", text)
    # A markdown link puts the value where the URL goes:
    # "[password](hunter2secret)" and the reference and
    # image spellings leaked whole. A real link target
    # (a URL, a path, an anchor, a file) stays; only a
    # credential-shaped bare value is taken.
    def _link_secret(match):
        value = match.group(3)
        if "/" in value or "://" in value or \
                value.startswith(("#", ".")) or \
                re.search(r"\.(?:md|html?|png|jpe?g|gif|"
                          r"svg|txt|pdf)$", value, re.I):
            return match.group(0)
        return (match.group(1) + match.group(2)
                + "[redacted]" + match.group(4))

    text = re.sub(
        r"(?i)(!?\[(?:[A-Za-z0-9_ -]{0,64}"
        r"(?:password|passwd|passphrase|passcode|"
        r"api[_ -]?key|access[_ -]?key|private[_ -]?key|"
        r"secret|token|credentials?))\])"
        r"(\(|\[)"
        r"((?=[^\s)\]]{0,128}?\d|[^\s)\]]{10,}|"
        r"(?-i:[^\s)\]]{0,128}?[A-Z][^\s)\]]{0,128}?[a-z]|"
        r"[^\s)\]]{0,128}?[a-z][^\s)\]]{0,128}?[A-Z]))[^\s)\]]+)"
        r"(\)|\])",
        _link_secret, text)
    out = _redact_password_inputs(text)
    out = _BRACKET_SECRET.sub(r"\1[redacted]", out)
    out = _DIGEST_RESPONSE.sub(r"\1[redacted]", out)
    out = _FAT_ARROW_SECRET.sub(r"\1[redacted]", out)
    out = _QUOTED_KEY_VALUE.sub(r"\1[redacted]", out)
    out = _QUOTED_SECRET.sub(r"\1[redacted]\2", out)
    out = _ESCAPED_QUOTED_SECRET.sub(r"\1[redacted]\2", out)
    out = _TWO_ARG_SECRET.sub(r"\1\3[redacted]\3", out)
    out = _NUMERIC_SECRET.sub(r"\1[redacted]", out)
    out = _XML_SECRET.sub(r"\1[redacted]\4", out)
    # A truncated paste has no closing tag at all:
    # "<password>hunter2secret" leaked whole beside the
    # closed element. The credential gate keeps
    # "<password>field is required" documentation prose.
    out = re.sub(
        r"(?i)(<(?:[A-Za-z0-9_-]{1,64}:)?[A-Za-z0-9_-]{0,64}"
        r"(?:password|passwd|passphrase|passcode|token|"
        r"secret|api[_-]?key|access[_-]?key|"
        r"private[_-]?key|credentials?)"
        r"[A-Za-z0-9_-]{0,64}(?:\s[^>]*)?(?<!/)>)"
        r"(?=[^<\s]{0,128}?\d|[^<\s]{10,}|"
        r"(?-i:[^<\s]{0,128}?[A-Z][^<\s]{0,128}?[a-z]|"
        r"[^<\s]{0,128}?[a-z][^<\s]{0,128}?[A-Z]))[^<\r\n]+",
        r"\1[redacted]", out)
    out = _XML_VALUE_SECRET.sub(r"\1[redacted]", out)
    out = _CODE_LABEL.sub(
        lambda m: (m.group(1) or m.group(2) or m.group(3)
                   or m.group(4))
        + "[redacted]", out)
    # A WIFI: QR payload carries the network password in
    # its P: field, and a bare "code: 123456" / "2fa:
    # 123456" / "totp 123456" names no code type for the
    # label pattern. Digit-gated, and a status/error/exit
    # code stays prose.
    out = re.sub(
        r"(?i)(\bWIFI:(?:[^;\r\n]*;)*?P:)[^;\r\n]+",
        r"\1[redacted]", out)
    out = re.sub(
        r"(?i)(?<!status )(?<!error )(?<!exit )(?<!http )"
        r"\b((?:code|2fa|totp|mfa)\s*(?:is\s+|[:=]\s*)"
        r"|(?:2fa|totp|mfa)\s+)\d{4,8}\b",
        r"\1[redacted]", out)
    out = _QUOTED_VALUE.sub(r"\1[redacted]", out)
    out = _PASSPHRASE.sub(r"\1[redacted]", out)
    # Private key blocks first: the space-separated label
    # pattern otherwise eats "BLOCK-----" after PRIVATE
    # KEY and the block pattern no longer recognises it.
    out = _PRIVATE_KEY.sub("[redacted private key]", out)
    # A PuTTY .ppk carries the key as base64 lines under
    # Private-Lines:, with a Private-MAC beside it; both
    # leaked whole. Public-Lines stays readable.
    out = re.sub(
        r"(?i)(Private-Lines:\s*\d+\r?\n)"
        r"(?:(?!Private-|Public-)[A-Za-z0-9+/=]+\r?\n?)+",
        r"\1[redacted]\n", out)
    out = re.sub(r"(?i)(Private-MAC:\s*)\S+",
                 r"\1[redacted]", out)
    # Both ssh-keygen passphrases on one line (-P old -N
    # new): the command-anchored pattern consumed the
    # first and stranded the second with no command word
    # left to anchor on.
    out = re.sub(
        r"\bssh-keygen\b[^\r\n]*",
        lambda m: re.sub(
            r"(\s-(?-i:[NP])\s*)"
            r"(?:'[^'\r\n]*'|\"[^\"\r\n]*\"|\S+)",
            r"\1[redacted]", m.group(0)),
        out)
    # chpasswd reads user:password lines, so the password
    # sits before the command word as often as after it:
    # "echo 'admin:hunter2' | chpasswd" and the heredoc
    # spelling both leaked whole. Gated on the command
    # name on the same line, so a bare user:word in prose
    # or a time stays readable.
    # Gated on the command name: without it the lookahead
    # rescanned the line at every colon, quadratically on
    # a long URL-shaped token.
    if "chpasswd" in out.lower():
        out = re.sub(
            r"(?i)(\b[\w.-]+:)[^\s'\"]+"
            r"(?=[^\r\n]{0,1024}?\bchpasswd\b)",
            r"\1[redacted]", out)
        out = re.sub(
            r"(?i)(\bchpasswd\b[^\r\n]*?\b[\w.-]+:)"
            r"[^\s'\"]+",
            r"\1[redacted]", out)
    _cli_triggers = (
        "password", "passwd", "passphrase", "passcode",
        "pass", "token", "secret", "credential", "creds",
        "key", "login", "auth", "session", "cookie",
        "jwt", "pin", "otp", "cvv", "cvc", "code",
        "seed", "mnemonic", "community", "backup",
        "recovery", "security", "maiden", "saml",
        "assertion", "kerberos", "sshpass", "mysql",
        "mariadb", "docker", "podman", "nerdctl",
        "ssh-keygen", "zip", "7z", "rar", "openssl",
        "storepass", "keypass", "htpasswd",
        "ansible-vault", "net user", "net use",
        "useradd", "usermod", "mkpasswd", "redis-cli",
        "mongo", "cqlsh", "mosquitto", "lftp",
        "rabbitmqctl", "etcdctl", "dscl", "pulumi",
        "yarn", "npm", "pnpm", "composer", "vault",
        "ngrok", "smbclient", "doctl", "helm",
        "skopeo", "oras", "buildah", "crane", "twine",
        "ncftp", "gem push", "sonar", "knife",
        "chef-server-ctl", "vercel", "cargo", "nuget",
        "sqlcmd", "osql", "bcp", "tsql", "sqsh",
        "isql", "iusql", "certutil", "gopass",
        "poetry", "choco", "rclone", "smbpasswd",
        "keyvault", "mqtt", "ldap", "snmp",
        "ipmitool", "cf login", "swift", "mc alias",
        "hatch", "perforce", "p4", "tfvc", "sqlplus",
        "expdp", "impdp", "sqlldr", "db2", "nodetool",
        "cypher-shell", "cloudflared", "bundle",
        "echo", "printf", "sudo", "wrangler",
        "firebase", "fly", "gcloud", "schtasks",
        "psexec", "winrs", "user_pw", "owner_pw",
        "input_pw", "codecov", "identified by",
        "db.auth", "config set", "kadmin", "addprinc",
        "networkcredential", "getconnection",
        "convertto-securestring", "--user", "pw",
        "user", "az ", "bw ", "pass insert")
    _lowered = out.lower()
    if any(trigger in _lowered
           for trigger in _cli_triggers) or re.search(
            r":\d{2,5}:[^:\s]+:[^:\s]+:", out):
        out = _CLI_SECRET.sub(
            lambda m: next(g for g in m.groups() if g)
            + "[redacted]", out)
    for _ in range(4):
        replaced = _MULTI_FLAG_SECRET.sub(r"\1[redacted]", out)
        if replaced == out:
            break
        out = replaced
    out = _URL_CREDENTIALS.sub(r"\1[redacted]@", out)
    out = _URL_QUERY_SECRET.sub(r"\1[redacted]", out)
    # A webhook/magic/reset URL carries its credential as
    # the path segment, with no ?name= for the query
    # pattern: /webhook/<token> and /reset-password/<token>
    # published whole. Short path words stay readable.
    # /reset/<token>, /verify-email/..., /invite/...,
    # /share/... and /download/... carry the same path
    # credential the shopfront linter already flags in a
    # homepage; here they were written to the ledger whole.
    out = re.sub(
        r"(?i)(/(?:webhooks?|hooks|magic|reset-password|"
        r"password-reset|reset|verify|verify-email|invite|"
        r"share|download|confirm|activate|login|auth|"
        r"unsubscribe)/)"
        r"[A-Za-z0-9._\-]{12,}",
        r"\1[redacted]", out)
    # Zapier/Make/IFTTT webhook URLs are posting
    # credentials in path form, like Slack/Discord above.
    # Only the https spelling was read, so the http,
    # protocol-relative, bare-host, uppercase, trailing-dot
    # and explicit-port forms leaked whole beside it.
    out = re.sub(
        r"(?i)\b(?:https?:)?(?://)?(?:[^/@\s]{1,128}@)?"
        r"(?:hooks\.zapier\.com|maker\.ifttt\.com"
        r"|hook\.[A-Za-z0-9.-]{0,128}\.make\.com)"
        r"\.?(?::\d+)?/\S+",
        "[redacted]", out)
    # A folded credential header puts the token (or its
    # tail) on the next, indented line: "Authorization:
    # Bearer\n abc..." redacted the scheme word and left
    # the token standing under it, and a split token left
    # its second half. The indented single-token
    # continuation is part of the header value.
    out = re.sub(
        r"(?im)^([ \t]*(?:(?:[a-z0-9]+-)*"
        r"(?:authorization|authentication|auth|token|"
        r"secret|password|passwd|credentials?|api-key|"
        r"access-key|subscription-key|cookie)"
        r"(?:-[a-z0-9]+)*)[ \t]*:[^\r\n]*)"
        r"(?:\r?\n[ \t]+\S+(?:[ \t]+\S+){0,3}[ \t]*$)+",
        r"\1 [redacted]", out)
    # The unindented paste is the same split: the scheme
    # word ends the header line and the token starts the
    # next one with no folding whitespace.
    out = re.sub(
        r"(?im)^([ \t]*(?:[a-z0-9]+-)*authorization"
        r"[ \t]*:[ \t]*(?:bearer|basic|token|digest|"
        r"negotiate|ntlm|apikey|api-key)[ \t]*)"
        r"\r?\n[ \t]*\S+[ \t]*$",
        r"\1[redacted]", out)
    out = _AUTH_HEADER.sub(r"\1[redacted]", out)
    out = _COOKIE.sub(
        lambda m: (m.group(1) + "[redacted]") if m.group(1)
        else (m.group(2) or m.group(3) or m.group(4))
        + "=[redacted]", out)
    out = _BEARER.sub("Bearer [redacted]", out)
    out = _BASIC.sub(_redact_basic, out)
    out = _SCHEME_TOKEN.sub(_redact_scheme_token, out)
    for pat in _SECRET_PATTERNS:
        # Keep the key name for key=value shapes only (see
        # _KEY_VALUE_PATTERNS): a Telegram token's colon kept
        # its bot id as the "key", and an Atlassian token's
        # "=checksum" kept the whole token.
        if pat in _KEY_VALUE_PATTERNS:
            out = pat.sub(
                lambda m: m.group(0).split("=")[0].split(":")[0]
                + "=[redacted]", out)
        else:
            out = pat.sub("[redacted]", out)
    return _redact_payment(out)


def canonical(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def receipt_hash(receipt: dict) -> str:
    body = {k: v for k, v in receipt.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode()).hexdigest()


def ledger_path(root: Path) -> Path:
    return root / LEDGER_DIR / LEDGER_FILE


def check_ledger_path(root: Path) -> Path:
    """The ledger path, refusing a symlink out of the root.

    A checked-out repo can carry .agent-receipts as a symlink
    to somewhere else entirely: recording then appended
    receipt JSON to that file (a workflow, a config), and a
    broken symlink created it. The ledger lives in the repo
    or it does not live at all."""
    path = ledger_path(root)
    # A missing root was created whole, directories and
    # all: recording into a mistyped path silently started
    # a new ledger there instead of failing. A root that
    # is a file raised NotADirectoryError past every
    # ValueError handler, and a symlink loop at the ledger
    # path raised RuntimeError the same way — a checked-out
    # repo can carry either.
    if not Path(root).is_dir():
        raise ValueError(
            f"refusing to use a ledger root that is not an "
            f"existing directory: {root}")
    try:
        root_resolved = Path(root).resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(
            f"refusing to use a ledger path that does not "
            f"resolve: {path}") from exc
    # Inside the repository is not safe enough: a ledger
    # symlink to an empty in-repo file (a workflow, a config)
    # passed the outside check and recording appended receipt
    # JSON into that file. The ledger resolves to its own
    # path or it is refused; the root itself may still be
    # reached through a symlink.
    expected = (root_resolved / LEDGER_DIR,
                root_resolved / LEDGER_DIR / LEDGER_FILE)
    for candidate, want in zip((path.parent, path), expected):
        try:
            resolved = candidate.resolve() \
                if candidate.is_symlink() else None
        except (OSError, RuntimeError) as exc:
            raise ValueError(
                f"refusing to use a ledger symlink that "
                f"does not resolve: {candidate}") from exc
        if resolved is not None and resolved != want:
            raise ValueError(
                f"refusing to use a ledger symlink that "
                f"points elsewhere: {candidate}")
    # A hard link is the same trick without the symlink:
    # appending receipts rewrote the workflow file the
    # ledger was linked to. A FIFO or device at the ledger
    # path blocked or swallowed the append instead.
    if path.parent.exists() and not path.parent.is_dir():
        # mkdir then raised FileExistsError past every
        # ValueError handler the CLI and callers rely on.
        raise ValueError(
            f"refusing to use a ledger directory that is not "
            f"a directory: {path.parent}")
    if path.exists() or path.is_symlink():
        if not path.is_file():
            raise ValueError(
                f"refusing to use a ledger that is not a "
                f"regular file: {path}")
        if path.stat().st_nlink > 1:
            raise ValueError(
                f"refusing to use a hard-linked ledger: {path}")
    return path


@contextmanager
def _ledger_append(root: Path):
    """The ledger open for append, exclusively locked.

    Two agents recording at once both read the same tail and
    appended receipts with the same index and prev_hash: the
    ledger this tool exists to keep verifiable broke under
    exactly the parallel use it is built for. The lock is on
    the ledger file itself, so no lock file pollutes the
    working tree or the changed-files list."""
    path = check_ledger_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    # The check above and the open are two moments: a
    # symlink swapped in between was followed, and the
    # append landed in whatever it pointed at. Refuse a
    # symlinked ledger at open time too, and recheck the
    # opened file is the regular, singly-linked file the
    # check approved.
    flags = os.O_RDWR | os.O_CREAT | os.O_APPEND
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o666)
    except OSError as exc:
        raise ValueError(
            f"refusing to open the ledger: {path} "
            f"({exc.strerror or exc})") from exc
    import stat as _stat

    info = os.fstat(fd)
    if not _stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
        os.close(fd)
        raise ValueError(
            f"refusing to use a ledger that is not a "
            f"regular, singly-linked file: {path}")
    handle = os.fdopen(fd, "a+b")
    try:
        try:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        except ImportError:  # Windows
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        yield handle
    finally:
        handle.close()


def _nested_too_deeply(line: str, cap: int = 100) -> bool:
    """True when JSON containers nest past ``cap``.

    Checked iteratively before json.loads: whether the
    parser itself raises RecursionError, parses the line
    and leaves hashing to recurse, or crashes depends on
    the interpreter build and stack depth (a codespace
    run failed where a local run passed). A receipt
    record() writes nests about four deep; brackets
    inside strings do not count.
    """
    depth = 0
    in_string = False
    escaped = False
    for char in line:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "{[":
            depth += 1
            if depth > cap:
                return True
        elif char in "}]":
            depth = max(0, depth - 1)
    return False


def read_receipts(root: Path) -> list[dict]:
    path = check_ledger_path(root)
    if not path.exists():
        return []
    receipts = []
    # Streamed, with a per-line cap: read_text().splitlines()
    # held a crafted ledger twice in memory, and a single
    # line of any size was parsed whole before the shape
    # caps could refuse it. No receipt record() writes
    # approaches 8MB of JSON (every field is capped), so a
    # longer line is not a receipt. utf-8-sig: an editor's
    # byte-order mark is not a corrupt ledger, and
    # refusing it named no receipt.
    def _lines():
        with path.open(encoding="utf-8-sig") as handle:
            for number, line in enumerate(handle, start=1):
                if len(line) > 8_000_000:
                    raise ValueError(
                        f"{path} line {number}: receipt "
                        f"line is implausibly long")
                yield number, line

    for number, line in _lines():
        if not line.strip():
            continue
        def _no_duplicates(pairs):
            # Duplicate keys are two receipts in one line: the
            # parser kept the last title and verified it, while
            # a reader (or another parser) saw the first.
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError(f"duplicate key {key!r}")
                obj[key] = value
            return obj

        def _no_constants(name):
            # NaN/Infinity are not JSON; a receipt carrying one
            # verified here and failed every strict parser.
            raise ValueError(f"non-JSON constant {name}")

        if _nested_too_deeply(line):
            raise ValueError(
                f"{path} line {number}: not valid JSON "
                f"(nested too deeply)")
        try:
            receipt = json.loads(
                line, object_pairs_hook=_no_duplicates,
                parse_constant=_no_constants)
        except RecursionError as exc:
            # A line nested thousands deep crashed verify()
            # with a traceback instead of failing it.
            raise ValueError(
                f"{path} line {number}: not valid JSON "
                f"(nested too deeply)") from exc
        except ValueError as exc:
            raise ValueError(
                f"{path} line {number}: not valid JSON "
                f"({getattr(exc, 'msg', exc)})") from exc
        if not isinstance(receipt, dict):
            raise ValueError(f"{path} line {number}: receipt is not a JSON object")
        receipts.append(receipt)
    return receipts


def git_info(root: Path) -> dict:
    def run(*args: str) -> str:
        try:
            r = subprocess.run(["git", *args], cwd=root, capture_output=True,
                               text=True, encoding="utf-8",
                               errors="replace", timeout=10)
            return r.stdout if r.returncode == 0 else ""
        except (OSError, subprocess.TimeoutExpired):
            return ""
    head = run("rev-parse", "HEAD").strip()
    changed = run("diff", "--name-only", "-z", "HEAD").split("\0") \
        if head else []
    # Porcelain -z: paths arrive raw, not C-quoted. The plain
    # form recorded "uni-\303\251.txt" for a file named
    # uni-é.txt, collapsed an untracked directory to "newdir/",
    # and — with no HEAD yet — missed every staged file in a
    # new repository, because only untracked rows were read.
    entries = run("status", "--porcelain", "-z",
                  "--untracked-files=all").split("\0")
    status_paths = []
    index = 0
    while index < len(entries):
        entry = entries[index]
        index += 1
        if len(entry) < 4:
            continue
        status_paths.append(entry[3:])
        if entry[0] in "RC" or entry[1] in "RC":
            # A rename/copy carries its source path as the
            # next NUL-separated field.
            if index < len(entries) and entries[index]:
                status_paths.append(entries[index])
            index += 1
    ledger = f"{LEDGER_DIR}/{LEDGER_FILE}"
    names = {name for name in changed + status_paths
             if name and name != ledger
             and not name.endswith("/" + ledger)}
    return {"head": head or None,
            "changed_files": sorted(names)}


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


# A receipt is a short proof note, not a file dump. Verify
# re-redacts every text field, and redaction costs ~17us a
# character across its patterns, so a hand-built 5MB title
# hung verify for over a minute and record() hung the same
# way redacting it on the way in. Fields past these sizes
# were never written by record() and fail the shape check;
# record() refuses them before redacting.
_TEXT_CAPS = {"title": 1000, "summary": 20000,
              "actor": 200, "approver": 200}
_ITEM_CAPS = {"claims": 1000, "unverified": 1000,
              "verified_urls": 2000}
_LIST_CAPS = {"claims": 50, "unverified": 50,
              "verified_urls": 50, "tests": 50,
              "changed_files": 1000}


def _has_surrogate(value) -> bool:
    # Iterative: a deeply nested hand-built value crashed
    # record()/verify() on recursion instead of failing.
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(char) <= 0xDFFF
                   for char in item):
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return False


def _is_verified_url(value) -> bool:
    """An http(s) URL with a host. "javascript:alert(1)",
    "not a url" and "https://" all verified clean beside a
    real link, so the summary claimed a checked page that
    is not a page at all. Shape only: never fetched."""
    if not isinstance(value, str) or not value.strip() \
            or any(char.isspace() or ord(char) < 0x20
                   for char in value):
        return False
    text = value.strip()
    # record() redacts a credential URL to
    # https://[redacted]@host/...; the brackets make
    # urlsplit reject the host, so record() wrote a
    # receipt its own verify() then refused. Parse the
    # redacted form as the page it names, and refuse a
    # URL still carrying real userinfo: "verified live"
    # must not publish a credential.
    redacted_userinfo = "://[redacted]@" in text
    if redacted_userinfo:
        text = text.replace("://[redacted]@", "://", 1)
    try:
        parts = urlsplit(text)
        # Accessing port raises on an out-of-range port.
        # Port 0 is in range and still no page: nothing
        # listens there, so the checked URL checked nothing.
        if parts.port == 0:
            return False
        hostname = parts.hostname
    except ValueError:
        return False
    if parts.username or parts.password:
        return False
    if parts.scheme not in ("http", "https") or not hostname:
        return False
    # A host no resolver accepts is not a checked page:
    # "https://-bad-.com", "https://example..com" and
    # "https://.example.com" verified clean beside a
    # real link. IP literals and a trailing root dot
    # stay; empty, overlong or hyphen-edged labels do not.
    if ":" in hostname:  # IPv6 literal, urlsplit-checked
        return True
    if parts.netloc.startswith("["):
        # An IPvFuture literal ("[v1.fe]") is urlsplit-
        # checked syntax no browser or resolver opens;
        # a bracketed host that is not IPv6 (handled
        # above) is that or nothing.
        return False
    host = hostname[:-1] if hostname.endswith(".") \
        else hostname
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    if all(label.isdigit() for label in labels):
        # A numeric host is an IPv4 address or nothing:
        # "999.999.999.999" and "1.2.3.4.5" verified clean
        # beside a real link, and no resolver opens either.
        # A single numeric label stays (a local address
        # spelling), as localhost does.
        if len(labels) > 1 and not (
                len(labels) == 4 and all(
                    int(label) <= 255 for label in labels)):
            return False
    return all(
        0 < len(label) <= 63
        and not label.startswith("-")
        and not label.endswith("-")
        and all(char.isalnum() or char in "-_"
                for char in label)
        for label in host.split("."))


def _shape_problems(receipt: dict, index: int) -> list[str]:
    """Fields a receipt must carry before its hash means anything.

    Without this, a shell object holding only index, prev_hash and a
    correctly computed hash verified cleanly while proving nothing,
    and summary/list crashed on the missing fields.
    """
    problems = []
    # Version 1 is an exact schema: an extra
    # "approved_by_everyone": true (or a second approver
    # under another name) verified clean and rode along
    # for any other reader to believe, while this summary
    # ignored it. Unknown fields are not proof.
    known = {"version", "index", "timestamp", "title",
             "summary", "actor", "approver", "git", "tests",
             "verified_urls", "claims", "unverified",
             "prev_hash", "hash"}
    if set(receipt) - known:
        problems.append(
            f"receipt {index}: unknown fields "
            + ", ".join(sorted(set(receipt) - known)))
    # A lone surrogate (JSON "\ud800") crashed receipt_hash
    # encoding instead of failing verification: no strict
    # parser or UTF-8 reader can read that receipt back.
    if _has_surrogate(receipt):
        problems.append(
            f"receipt {index}: text holds a lone surrogate")

    def bad(field):
        problems.append(f"receipt {index}: {field} is missing or the wrong type")

    # True == 1 in Python: a boolean version verified clean.
    if not _is_int(receipt.get("version")) or receipt["version"] != 1:
        bad("version")
    if not _is_int(receipt.get("index")):
        bad("index")
    timestamp = receipt.get("timestamp")
    if not isinstance(timestamp, str):
        bad("timestamp")
    else:
        try:
            parsed = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00"))
            # A bare date or a naive time is not the instant
            # record() writes; either verified as a timestamp
            # no reader could place.
            if parsed.tzinfo is None:
                bad("timestamp")
        except ValueError:
            bad("timestamp")
    if not isinstance(receipt.get("title"), str) \
            or not receipt["title"].strip() \
            or len(receipt["title"]) > _TEXT_CAPS["title"]:
        bad("title")
    for field in ("summary", "actor", "approver"):
        if not isinstance(receipt.get(field), str) \
                or len(receipt[field]) > _TEXT_CAPS[field]:
            bad(field)
    # A blank actor is proof by nobody: the approver may
    # be blank ("nobody yet"), the actor may not.
    if isinstance(receipt.get("actor"), str) \
            and not receipt["actor"].strip():
        bad("actor")
    git = receipt.get("git")
    if not isinstance(git, dict):
        bad("git")
    else:
        # A head is a commit hash (40 hex, or 64 in a SHA-256
        # repo), not free text: arbitrary text here rode into
        # the Markdown summary inside backticks and broke out.
        head = git.get("head")
        if head is not None and not (
                isinstance(head, str)
                and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head)):
            bad("git.head")
        if set(git) - {"head", "changed_files"}:
            bad("git unknown fields")
        changed = git.get("changed_files")
        # git_info only ever writes sorted relative paths.
        # An absolute path (a home directory, a key file),
        # a ../ escape or a duplicated entry verified clean
        # in a hand-built receipt and rode into the ledger
        # as if git had reported it. The backslash spellings
        # of the same escapes (..\..\etc\passwd,
        # \\server\share, C:secret) verified clean beside
        # the forward-slash forms that were refused; a
        # backslash inside a plain filename is git's to
        # report and stays.
        if not isinstance(changed, list) \
                or len(changed) > _LIST_CAPS["changed_files"] \
                or not all(
                    isinstance(item, str) and item
                    and len(item) <= 300
                    and not item.startswith(("/", "~", "\\\\"))
                    and not re.match(r"[A-Za-z]:", item)
                    and ".." not in re.split(r"[/\\]", item)
                    for item in changed) \
                or changed != sorted(set(changed)):
            bad("git.changed_files")
    tests = receipt.get("tests")
    # A blank command "passed" and a blank URL was "verified
    # live": empty proof fields verified as proof. An exit
    # code of 10**30 verified too: no process exits with
    # one (a signal death is a small negative, a Windows
    # status fits in 32 bits).
    if not isinstance(tests, list) \
            or len(tests) > _LIST_CAPS["tests"] or not all(
            isinstance(item, dict)
            and isinstance(item.get("command"), str)
            and item["command"].strip()
            and len(item["command"]) <= 1000
            and _is_int(item.get("exit_code"))
            and -(2 ** 31) <= item["exit_code"] < 2 ** 32
            and set(item) <= {"command", "exit_code"}
            for item in tests):
        bad("tests")
    for field in ("claims", "unverified"):
        value = receipt.get(field)
        if not isinstance(value, list) \
                or len(value) > _LIST_CAPS[field] or not all(
                isinstance(item, str) and item.strip()
                and len(item) <= _ITEM_CAPS[field]
                for item in value):
            bad(field)
    urls = receipt.get("verified_urls")
    if not isinstance(urls, list) \
            or len(urls) > _LIST_CAPS["verified_urls"] or not all(
            isinstance(item, str)
            and len(item) <= _ITEM_CAPS["verified_urls"]
            and _is_verified_url(item) for item in urls):
        bad("verified_urls")
    # A rehashed receipt carrying a live secret verified
    # clean: record() redacts every field, so a field
    # redaction would still change was never recorded
    # through it, and the summary printed the secret as
    # proof. Unredacted text is not a receipt.
    texts = [receipt.get(field) for field in
             ("title", "summary", "actor", "approver")]
    for field in ("claims", "unverified", "verified_urls"):
        value = receipt.get(field)
        if isinstance(value, list):
            texts.extend(value)
    if isinstance(tests, list):
        texts.extend(
            item.get("command") for item in tests
            if isinstance(item, dict))
    if isinstance(git, dict) and isinstance(
            git.get("changed_files"), list):
        texts.extend(git["changed_files"])
    # Oversize text already failed the shape check above;
    # re-redacting it here is the hang the caps exist to
    # stop, so only in-cap text is re-read for secrets.
    # One joined pass first: redacting a thousand short
    # changed-file paths one call at a time cost over a
    # second in pattern overhead alone. A joined match
    # that no single field makes (a key at the end of one
    # field, its value at the start of the next) is
    # settled by the per-field pass.
    in_cap = [text for text in texts
              if isinstance(text, str) and len(text) <= 20000]
    joined = "\n".join(in_cap)
    if redact(joined) != joined and any(
            redact(text) != text for text in in_cap):
        problems.append(
            f"receipt {index}: text holds an unredacted secret")
    for field in ("prev_hash", "hash"):
        value = receipt.get(field)
        if not isinstance(value, str) or not _HEX64.match(value):
            bad(field)
    return problems


def _chain_problems(receipts: list[dict]) -> list[str]:
    problems: list[str] = []
    prev = GENESIS
    prev_time = None
    now = datetime.now(timezone.utc)
    for i, r in enumerate(receipts):
        # A receipt backdated years before its predecessor,
        # or dated years in the future, verified clean once
        # rehashed: the chain proved order but the times
        # claimed a history that never happened. A day of
        # slack covers clock skew between machines sharing
        # a ledger; more than that is a rewritten time.
        stamp = r.get("timestamp")
        if isinstance(stamp, str):
            try:
                moment = datetime.fromisoformat(
                    stamp.replace("Z", "+00:00"))
            except ValueError:
                moment = None
            if moment is not None and moment.tzinfo is not None:
                # Timedelta.days floors: a receipt 47
                # hours in the future, or 47 hours before
                # its predecessor, read as one day and
                # passed the one-day slack. Measure the
                # slack exactly, and against the latest
                # time seen: stepping back 23 hours at a
                # time walked a ledger back years, each
                # step inside the slack.
                if (moment - now).total_seconds() > 86400:
                    problems.append(
                        f"receipt {i}: timestamp is in the "
                        f"future")
                if prev_time is not None and \
                        (prev_time - moment).total_seconds() \
                        > 86400:
                    problems.append(
                        f"receipt {i}: timestamp goes "
                        f"backwards")
                if prev_time is None or moment > prev_time:
                    prev_time = moment
        problems.extend(_shape_problems(r, i))
        if r.get("index") != i:
            problems.append(f"receipt {i}: index is {r.get('index')}")
        if r.get("prev_hash") != prev:
            problems.append(f"receipt {i}: prev_hash does not match previous receipt")
        if not _has_surrogate(r):
            try:
                hashed = receipt_hash(r)
            except RecursionError:
                problems.append(
                    f"receipt {i}: nested too deeply to hash")
            else:
                if r.get("hash") != hashed:
                    problems.append(
                        f"receipt {i}: hash mismatch "
                        f"(tampered or corrupted)")
        if isinstance(r.get("hash"), str):
            prev = r["hash"]
    return problems


def record(root: Path, *, title: str, summary: str = "",
           tests: list[dict] | None = None, urls: list[str] | None = None,
           claims: list[str] | None = None, unverified: list[str] | None = None,
           approver: str = "", actor: str = "agent") -> dict:
    # Refuse input that would write a receipt verify() then rejects:
    # a blank title, a bare string where a list belongs (recorded
    # one character per entry), or a fractional/boolean exit code
    # silently truncated to an integer nobody reported.
    if not isinstance(title, str) or not title.strip():
        raise ValueError("title must be a non-empty string")
    # Size caps before any redaction: redacting a pasted
    # megabyte hung record() exactly as it hung verify().
    for field, value in (("title", title), ("summary", summary),
                         ("approver", approver), ("actor", actor)):
        if isinstance(value, str) \
                and len(value) > _TEXT_CAPS[field]:
            raise ValueError(
                f"{field} is over {_TEXT_CAPS[field]} characters")
    for field, value in (("claims", claims),
                         ("unverified", unverified),
                         ("verified_urls", urls),
                         ("tests", tests)):
        if isinstance(value, list) \
                and len(value) > _LIST_CAPS[field]:
            raise ValueError(
                f"{field} holds over {_LIST_CAPS[field]} entries")
    if _has_surrogate([title, summary, approver, actor,
                       tests, urls, claims, unverified]):
        raise ValueError("receipt text holds a lone surrogate")
    if isinstance(actor, str) and not redact(actor).strip():
        raise ValueError("actor must be a non-empty string")
    if not redact(title).strip():
        # A title of invisible characters passed the strip
        # check, redacted to blank, and record() wrote a
        # receipt its own verify() then rejected.
        raise ValueError("title must be a non-empty string")
    for field, value in (("summary", summary), ("approver", approver),
                         ("actor", actor)):
        if not isinstance(value, str):
            raise ValueError(f"{field} must be a string")
    if urls is not None and (not isinstance(urls, list)
                             or not all(isinstance(u, str)
                                        and _is_verified_url(
                                            redact(u))
                                        for u in urls)):
        raise ValueError(
            "urls must be a list of http(s) URLs with a host")
    for field, value in (("claims", claims),
                         ("unverified", unverified)):
        # Invisible-only text passed the strip check, redacted
        # to blank, and record() wrote a receipt its own
        # verify() then rejected — the title guard, one field
        # over. What is checked is what will be written.
        if value is not None and (not isinstance(value, list)
                                  or not all(isinstance(v, str)
                                             and redact(v).strip()
                                             for v in value)):
            raise ValueError(
                f"{field} must be a list of non-empty strings")
    if tests is not None:
        if not isinstance(tests, list) or not all(
                isinstance(t, dict)
                and isinstance(t.get("command"), str)
                and redact(t["command"]).strip()
                and _is_int(t.get("exit_code")) for t in tests):
            raise ValueError(
                "tests must be a list of {command, exit_code} with an "
                "integer exit_code")
    with _ledger_append(root) as handle:
        receipts = read_receipts(root)
        if receipts:
            # Never chain a new receipt onto a broken ledger: that would
            # bury the tampering under fresh, valid-looking history.
            problems = _chain_problems(receipts)
            if problems:
                raise ValueError(
                    "refusing to record onto a ledger that does not verify: "
                    + "; ".join(problems))
        prev = receipts[-1]["hash"] if receipts else GENESIS
        git = git_info(root)
        # Two files named after the secrets they hold
        # redacted to the same entry, and record() wrote a
        # receipt its own verify() rejected as duplicated;
        # redaction can also reorder the sorted list.
        git["changed_files"] = sorted(
            {redact(name) for name in git["changed_files"]})
        receipt = {
            "version": 1,
            "index": len(receipts),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "title": redact(title),
            "summary": redact(summary),
            "actor": redact(actor),
            "approver": redact(approver),
            # A filename is recorded text too: a changed file named
            # after the token it holds was the one field written to
            # the ledger unredacted (see git above).
            "git": git,
            "tests": [{"command": redact(t["command"]), "exit_code": t["exit_code"]}
                      for t in (tests or [])],
            "verified_urls": [redact(u) for u in (urls or [])],
            "claims": [redact(c) for c in (claims or [])],
            "unverified": [redact(u) for u in (unverified or [])],
            "prev_hash": prev,
        }
        receipt["hash"] = receipt_hash(receipt)
        # Last guard: never write a receipt verify() would
        # reject (a redacted field grown past its cap, a
        # changed-file list past the shape limit). Refusing
        # loudly beats burying an unverifiable receipt.
        problems = _shape_problems(receipt, receipt["index"])
        if problems:
            raise ValueError(
                "refusing to record a receipt that would not "
                "verify: " + "; ".join(problems))
        # A ledger whose last line lost its newline (an editor,
        # a truncated copy) verified clean, then the next
        # append concatenated two receipts onto one line and
        # broke both.
        handle.seek(0, os.SEEK_END)
        if handle.tell():
            handle.seek(-1, os.SEEK_END)
            separator = "" if handle.read(1) == b"\n" else "\n"
            handle.seek(0, os.SEEK_END)
        else:
            separator = ""
        handle.write((separator + canonical(receipt) + "\n").encode("utf-8"))
        handle.flush()
        os.fsync(handle.fileno())
    return receipt


def verify(root: Path, expect_head: str = "",
           expect_count: int | None = None) -> tuple[bool, list[str]]:
    """Check index order, hash chain and per-receipt hashes.

    The chain alone cannot detect deletion of the newest receipts:
    a truncated ledger is still internally consistent. Pass the head
    hash or receipt count recorded somewhere else (a release note, a
    pull request) as expect_head / expect_count to anchor the tail.
    """
    problems: list[str] = []
    if expect_count is not None and (
            not _is_int(expect_count) or expect_count < 0):
        problems.append("expected count must be a non-negative integer")
    # A non-string anchor (an int or bytes from a caller
    # reading it out of JSON) crashed the regex instead of
    # failing verification like a malformed string does.
    if expect_head and not (isinstance(expect_head, str)
                            and _HEX64.match(expect_head)):
        problems.append(
            "expected head must be a full 64-character lowercase hex hash")
    try:
        receipts = read_receipts(root)
    except ValueError as exc:
        return (False, [str(exc)])
    if not receipts:
        # An empty or missing ledger proves nothing. Passing here would
        # let CI go green on a repository with no receipts at all.
        return (False, [f"no receipts found at {ledger_path(root)}"])
    problems.extend(_chain_problems(receipts))
    if _is_int(expect_count) and expect_count >= 0 \
            and len(receipts) != expect_count:
        problems.append(
            f"expected {expect_count} receipt(s), found {len(receipts)}")
    if isinstance(expect_head, str) and _HEX64.match(expect_head) \
            and receipts[-1].get("hash") != expect_head:
        problems.append("head hash does not match the expected anchor")
    return (not problems, problems)


def _flat(text: str) -> str:
    # Flattened is not the same as inert: a title holding
    # [click](https://...) or <a href=...> rendered as a live
    # link in the summary a reviewer reads as proof. Escape the
    # characters that open links, images and raw HTML, and drop
    # control/bidi characters: an ANSI escape recoloured the
    # terminal list, and a right-to-left override made the
    # summary read as different words than it held.
    cleaned = "".join(
        char for char in str(text)
        if char in "\t\n\r" or (ord(char) >= 0x20 and ord(char) != 0x7F
                                and not 0x202A <= ord(char) <= 0x202E
                                and not 0x2066 <= ord(char) <= 0x2069
                                # Invisible format/tag characters
                                # make the summary read as words
                                # it does not hold.
                                and not 0x200B <= ord(char) <= 0x200F
                                and not 0x2060 <= ord(char) <= 0x2064
                                and ord(char) not in (0x00AD, 0x180E,
                                                      0xFEFF)
                                and not 0xE0000 <= ord(char) <= 0xE007F))
    flat = " ".join(cleaned.split()).replace("`", "'")
    for char in "\\[]<>":
        flat = flat.replace(char, "\\" + char)
    # Flattened onto its own line, a summary starting with
    # "# Approved by everyone" rendered as a heading in the
    # proof a reviewer reads, and "- item" / "1. item" as a
    # list the receipt never made. Escape the opener.
    # A tilde fence opener on its own line swallows the
    # rest of the summary into a code block, hiding the
    # approval and hash lines under it.
    if re.match(r"~{3,}", flat):
        flat = "\\" + flat
    elif re.match(r"#{1,6}(?:\s|$)", flat):
        flat = "\\" + flat
    elif re.match(r"[-+*]\s", flat):
        flat = "\\" + flat
    else:
        flat = re.sub(r"^(\d+)([.)])(\s)", r"\1\\\2\3", flat)
    if re.fullmatch(r"=+|-{3,}|\*{3,}|_{3,}", flat):
        flat = "\\" + flat
    return flat


def markdown_summary(receipt: dict) -> str:
    # A hand-built corrupt shape is summarised as the empty
    # receipt it is, not a traceback: a string receipt, a
    # string git, tests=123 and a bare-string verified_urls
    # (iterated one character per URL line) all
    # crashed or forged lines here.
    if not isinstance(receipt, dict):
        receipt = {}

    def _list(field):
        value = receipt.get(field)
        return value if isinstance(value, list) else []

    # Index and hash are flattened like every other field:
    # a hand-built dict carrying a newline in either forged
    # extra headings in the summary a reviewer reads.
    lines = [f"### Receipt #{_flat(receipt.get('index', '?'))}: "
             f"{_flat(receipt.get('title', 'untitled'))}", ""]
    if receipt.get("summary"):
        lines += [_flat(receipt["summary"]), ""]
    # The summary is what a reviewer reads in a pull request
    # or job summary, and it carried no date or actor: a
    # months-old receipt presented as the latest proof with
    # nothing saying when, or by whom, it was recorded.
    recorded = _flat(receipt.get("timestamp", "")) or "an unknown time"
    actor = _flat(receipt.get("actor", "")) or "an unknown actor"
    lines.append(f"- Recorded: {recorded} by {actor}")
    git = receipt.get("git")
    if not isinstance(git, dict):
        git = {}
    if git.get("head"):
        # Flattened like every other field: verify() now insists
        # on a hex head, but a summary built directly from a
        # dict must not let one break out of the backticks.
        lines.append(f"- Head commit: `{_flat(str(git['head'])[:12])}`")
    changed = git.get("changed_files")
    if isinstance(changed, list) and changed:
        lines.append(f"- Files changed: {len(changed)}")
    for t in _list("tests"):
        if not isinstance(t, dict):
            continue
        code = t.get("exit_code")
        # True == 1 and False == 0: a boolean exit code is
        # corrupt, not a pass.
        mark = "passed" if _is_int(code) and code == 0 else \
            f"FAILED (exit {_flat(code) if _is_int(code) else '?'})"
        lines.append(f"- Test `{_flat(t.get('command', ''))}`: {mark}")
    for url in _list("verified_urls"):
        lines.append("- URL the recorder says they checked "
                     f"(this tool does not fetch it): {_flat(url)}")
    for claim in _list("claims"):
        lines.append(f"- Claim: {_flat(claim)}")
    for item in _list("unverified"):
        lines.append(f"- Not verified: {_flat(item)}")
    if receipt.get("approver"):
        lines.append(f"- Approved by: {_flat(receipt['approver'])}")
    else:
        lines.append("- Approved by: nobody yet")
    lines.append(
        f"- Receipt hash: `{_flat(str(receipt.get('hash', ''))[:16])}…`")
    return "\n".join(lines) + "\n"
