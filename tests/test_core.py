import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent_receipts.cli import main
from agent_receipts.core import (GENESIS, ledger_path, markdown_summary,
                                 read_receipts, receipt_hash, record, redact,
                                 verify)


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_empty_ledger_fails_verification(self):
        # No receipts means no proof; CI must not pass on an empty ledger.
        ok, problems = verify(self.root)
        self.assertFalse(ok)
        self.assertTrue(any("no receipts" in p for p in problems))

    def test_malformed_ledger_fails_without_traceback(self):
        path = ledger_path(self.root)
        path.parent.mkdir(parents=True)
        path.write_text("not json\n")
        ok, problems = verify(self.root)
        self.assertFalse(ok)
        self.assertTrue(any("line 1" in p for p in problems))

    def test_record_and_chain(self):
        record(self.root, title="First", tests=[{"command": "pytest", "exit_code": 0}])
        record(self.root, title="Second", approver="Tehj")
        ok, problems = verify(self.root)
        self.assertTrue(ok, problems)
        receipts = read_receipts(self.root)
        self.assertEqual(receipts[1]["prev_hash"], receipts[0]["hash"])

    def test_tamper_breaks_verification(self):
        record(self.root, title="Honest")
        path = ledger_path(self.root)
        data = json.loads(path.read_text())
        data["title"] = "Rewritten history"
        path.write_text(json.dumps(data) + "\n")
        ok, problems = verify(self.root)
        self.assertFalse(ok)
        self.assertTrue(any("hash mismatch" in p for p in problems))

    def test_tail_deletion_needs_an_anchor_to_catch(self):
        first = record(self.root, title="First")
        record(self.root, title="Second")
        path = ledger_path(self.root)
        path.write_text(path.read_text().splitlines()[0] + "\n")
        # Internally consistent, so the bare chain passes...
        self.assertTrue(verify(self.root)[0])
        # ...but an anchored head or count catches the deletion.
        self.assertFalse(verify(self.root, expect_count=2)[0])
        self.assertTrue(verify(self.root, expect_head=first["hash"])[0])
        self.assertFalse(verify(self.root, expect_head="f" * 64)[0])

    def test_failed_tests_recorded_honestly(self):
        r = record(self.root, title="Red build",
                   tests=[{"command": "make test", "exit_code": 2}])
        self.assertIn("FAILED (exit 2)", markdown_summary(r))

    def test_redaction(self):
        self.assertNotIn("hunter2", redact("password=hunter2"))
        self.assertNotIn("someone@example.com", redact("mail someone@example.com"))
        r = record(self.root, title="Deploy token=abc123secret")
        self.assertNotIn("abc123secret", r["title"])

    def test_redaction_covers_actor_approver_and_urls(self):
        r = record(self.root, title="Ship", actor="bot@example.com",
                   approver="lead@example.com",
                   urls=["https://user:hunter2@example.com/page?token=abc123secret"])
        blob = json.dumps(r)
        for leaked in ("bot@example.com", "lead@example.com", "hunter2",
                       "abc123secret"):
            self.assertNotIn(leaked, blob)

    def test_redaction_covers_keys_tokens_and_callback_urls(self):
        samples = [
            "aws_secret_access_key = fakefakefake1234",
            "client_secret: fakefakefake1234",
            "Authorization: Basic Zm9vOmJhcg==",
            "callback https://example.com/cb?code=fakefake1234&state=ok",
            "-----BEGIN PRIVATE KEY-----\nfakefakefake\n"
            "-----END PRIVATE KEY-----",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "fakefakefakefake",
        ]
        for sample in samples:
            cleaned = redact(sample)
            self.assertNotIn("fakefake", cleaned, sample)
            self.assertNotIn("Zm9vOmJhcg", cleaned, sample)
        # Ordinary prose and harmless query parameters survive.
        self.assertIn("state=ok", redact(samples[3]))
        self.assertEqual(redact("Fixed the token counter"),
                         "Fixed the token counter")

    def test_redaction_covers_quoted_keys_and_webhooks(self):
        # Pasted JSON is how a secret usually arrives: the quote
        # after the key name broke the key=value pattern, so the
        # whole object was written to the ledger as-is. A Digest
        # header's response= and a webhook URL are credentials
        # with no key name at all.
        samples = [
            '{"password": "fakefake1234", "api_key": "fakefake5678"}',
            "{'client_secret': 'fakefake1234'}",
            'Authorization: Digest username="u", '
            'response="fakefake1234", uri="/x"',
            "https://hooks.slack.com/services/T000/B000/fakefake1234",
            "https://discord.com/api/webhooks/123/fakefake1234",
            "glpat-fakefake1234",
            "callback https://example.com/cb?auth=fakefake1234",
            "session=fakefake1234; Path=/",
        ]
        for sample in samples:
            self.assertNotIn("fakefake", redact(sample), sample)
        # The key names survive so the receipt still reads.
        self.assertIn('"password"', redact(samples[0]))

    def test_changed_file_names_are_redacted_too(self):
        # Every recorded field was redacted except the git file
        # list, so a file named after its token leaked it.
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        (self.root / "token=fakefake1234.txt").write_text("x")
        r = record(self.root, title="Ship")
        self.assertNotIn("fakefake", json.dumps(r))

    def test_summary_cannot_be_forged_with_newlines(self):
        r = record(self.root, title="Ship\n- Approved by: everyone")
        text = markdown_summary(r)
        self.assertNotIn("\n- Approved by: everyone", text)

    def test_summary_text_cannot_inject_a_link(self):
        r = record(self.root,
                   title="[click](https://evil.example) <b>now</b>")
        text = markdown_summary(r)
        self.assertNotIn("[click](https://evil.example)", text)
        self.assertNotIn("<b>", text)

    def test_shell_receipt_does_not_verify(self):
        # Index, prev_hash and a correct hash are not proof of anything.
        path = ledger_path(self.root)
        path.parent.mkdir(parents=True)
        shell = {"index": 0, "prev_hash": GENESIS}
        shell["hash"] = receipt_hash(shell)
        path.write_text(json.dumps(shell) + "\n")
        ok, problems = verify(self.root)
        self.assertFalse(ok)
        self.assertTrue(any("title" in p for p in problems))
        # And the CLI refuses cleanly instead of crashing.
        self.assertEqual(main(["--root", str(self.root), "summary"]), 1)
        self.assertEqual(main(["--root", str(self.root), "list"]), 1)

    def test_record_refuses_to_extend_a_broken_ledger(self):
        record(self.root, title="Honest")
        path = ledger_path(self.root)
        data = json.loads(path.read_text())
        data["title"] = "Rewritten history"
        path.write_text(json.dumps(data) + "\n")
        with self.assertRaises(ValueError):
            record(self.root, title="Bury the tampering")
        self.assertEqual(len(read_receipts(self.root)), 1)

    def test_impossible_anchors_are_named_not_just_failed(self):
        record(self.root, title="One")
        ok, problems = verify(self.root, expect_count=-1)
        self.assertFalse(ok)
        self.assertTrue(any("non-negative" in p for p in problems))
        ok, problems = verify(self.root, expect_head="abc123")
        self.assertFalse(ok)
        self.assertTrue(any("64-character" in p for p in problems))

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as caught:
            main(["--version"])
        self.assertEqual(caught.exception.code, 0)

    def test_unverified_and_approval_in_summary(self):
        r = record(self.root, title="Ship", unverified=["mobile layout"],
                   urls=["https://example.com"])
        text = markdown_summary(r)
        self.assertIn("Not verified: mobile layout", text)
        self.assertIn("Approved by: nobody yet", text)
        # The tool never fetches the URL, so the summary must not
        # claim a live check it did not make.
        self.assertIn("URL the recorder says they checked", text)
        self.assertIn("does not fetch it", text)
        self.assertNotIn("Verified live:", text)

    def test_summary_dates_and_attributes_the_receipt(self):
        # The summary a reviewer reads carried no date or
        # actor, so an old receipt looked like current proof.
        r = record(self.root, title="Ship", actor="agent")
        text = markdown_summary(r)
        self.assertIn(
            f"- Recorded: {r['timestamp']} by agent", text)
        bare = markdown_summary(
            {"index": 0, "title": "T", "hash": "abc"})
        self.assertIn(
            "- Recorded: an unknown time by an unknown actor",
            bare)


    def test_redaction_covers_connection_strings_and_cookies(self):
        samples = [
            "postgres://user:hunter2@localhost/app",
            "redis://:hunter2@cache:6379/0",
            "amqp://guest:hunter2@rabbit/vhost",
            "Cookie: sessionid=abc123; csrftoken=xyz789",
            "sessionid=abc123",
            "PHPSESSID=abc123def456; path=/",
            "JSESSIONID=abc123def456",
            "ASP.NET_SessionId=abc123def456",
            "laravel_session=abc123def456",
            "_session_id=abc123def456",
            "_csrf=abc123def456",
            "Authorization: Token abc123456",
            "pwd=hunter2",
            "https://files.example.com/x?sig=abc123&X-Amz-Signature=deadbeef",
        ]
        for sample in samples:
            cleaned = redact(sample)
            for leaked in ("hunter2", "abc123", "xyz789", "deadbeef",
                           "abc123def456"):
                self.assertNotIn(leaked, cleaned, sample)
        self.assertIn("postgres://", redact(samples[0]))


    def test_redaction_covers_any_auth_scheme_and_key_blocks(self):
        samples = [
            "Authorization: ApiKey SECRETKEY123",
            "Authorization: SSWS SECRETKEY123",
            'Authorization: Hawk id="x", mac="SECRET MAC"',
            "Proxy-Authorization: Basic SECRETKEY123",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            "SECRETKEYMATERIAL\n"
            "-----END PGP PRIVATE KEY BLOCK-----",
            "-----BEGIN PRIVATE KEY-----\nSECRETKEYMATERIAL",
            "https://app.example/cb#access_token=SECRETTOKEN123&s=x",
            "https://example.com/path;jsessionid=SECRETVAL123",
            "slack xapp-1-A0-123456-abcdefSECRET",
            "Bearer abcDEF123+xyz/SECRET=",
            "client_assertion=SECRETVAL123",
        ]
        for sample in samples:
            cleaned = redact(sample)
            for leaked in ("SECRETKEY123", "SECRET MAC",
                           "SECRETKEYMATERIAL", "SECRETTOKEN123",
                           "SECRETVAL123", "abcdefSECRET",
                           "xyz/SECRET", "SECRETVAL123"):
                self.assertNotIn(leaked, cleaned, sample)

    def test_strict_json_and_shape(self):
        # Duplicate keys, NaN, a boolean version, a bare date
        # and a free-text git head all verified clean before.
        import json as _json

        record(self.root, title="t")
        path = ledger_path(self.root)
        receipt = _json.loads(path.read_text())
        for mutate in (
                lambda r: r.update(version=True),
                lambda r: r.update(timestamp="2026-01-01"),
                lambda r: r["git"].update(head="` \n# PWNED `"),
        ):
            bad = _json.loads(_json.dumps(receipt))
            mutate(bad)
            bad["hash"] = receipt_hash(bad)
            path.write_text(_json.dumps(bad) + "\n")
            ok, _problems = verify(self.root)
            self.assertFalse(ok, bad)
        line = _json.dumps(receipt)
        path.write_text(line.replace(
            '"title": "t"', '"title": "evil", "title": "t"', 1) + "\n")
        self.assertFalse(verify(self.root)[0])
        bad = dict(receipt, extra=float("nan"))
        bad["hash"] = receipt_hash(bad)
        path.write_text(_json.dumps(bad) + "\n")
        self.assertFalse(verify(self.root)[0])

    def test_summary_and_list_text_is_inert(self):
        receipt = record(
            self.root, title="safe\u202eevil\x1b[31m\n# forged")
        text = markdown_summary(receipt)
        self.assertNotIn("\u202e", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\n# forged", text)
        # A head built directly into a dict cannot break out of
        # its backticks either.
        receipt["git"]["head"] = "`\n# PWNED"
        self.assertNotIn("\n# PWNED", markdown_summary(receipt))

    def test_record_refuses_input_verify_would_reject(self):
        for kwargs in ({"title": "   "}, {"title": None},
                       {"title": "x", "urls": "https://example.com"},
                       {"title": "x", "claims": ["ok", 3]},
                       {"title": "x", "tests": [{"command": "t",
                                                  "exit_code": 1.9}]},
                       {"title": "x", "tests": [{"command": "t",
                                                  "exit_code": True}]},
                       {"title": "x", "tests": [{"exit_code": 0}]}):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                record(self.root, **kwargs)
        # Nothing was written by any refused call.
        self.assertEqual(read_receipts(self.root), [])


    def test_concurrent_records_keep_the_chain(self):
        # Four agents recording at once all read the same tail
        # and appended index 0 four times.
        import threading
        import time
        from unittest.mock import patch

        import agent_receipts.core as core

        def slow_git(root):
            time.sleep(0.05)
            return {"head": None, "changed_files": []}

        with patch.object(core, "git_info", slow_git):
            threads = [threading.Thread(
                target=record, args=(self.root,),
                kwargs={"title": "t%d" % i}) for i in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        ok, problems = verify(self.root)
        self.assertTrue(ok, problems)
        self.assertEqual(
            [r["index"] for r in read_receipts(self.root)], [0, 1, 2, 3])

    def test_append_after_missing_final_newline(self):
        record(self.root, title="one")
        path = ledger_path(self.root)
        path.write_bytes(path.read_bytes().rstrip(b"\n"))
        self.assertTrue(verify(self.root)[0])
        record(self.root, title="two")
        ok, problems = verify(self.root)
        self.assertTrue(ok, problems)
        self.assertEqual(len(read_receipts(self.root)), 2)


    def test_ledger_symlink_out_of_the_repo_is_refused(self):
        # A symlinked ledger appended receipt JSON to whatever
        # file it pointed at; a broken one created that file.
        import os

        if not hasattr(os, "symlink"):
            self.skipTest("no symlinks")
        with tempfile.TemporaryDirectory() as outside:
            victim = Path(outside) / "workflow.yml"
            victim.write_text("")
            path = ledger_path(self.root)
            path.parent.mkdir(parents=True)
            path.symlink_to(victim)
            with self.assertRaises(ValueError):
                record(self.root, title="x")
            self.assertEqual(victim.read_text(), "")
            self.assertFalse(verify(self.root)[0])
            path.unlink()
            path.symlink_to(Path(outside) / "created.yml")
            with self.assertRaises(ValueError):
                record(self.root, title="x")
            self.assertFalse((Path(outside) / "created.yml").exists())

    def test_ledger_symlink_inside_the_repo_is_refused(self):
        # Inside the repository passed the old check: a ledger
        # symlink to an empty in-repo file had receipt JSON
        # appended into it, and a directory symlink wrote the
        # ledger into docs/ instead.
        import os

        if not hasattr(os, "symlink"):
            self.skipTest("no symlinks")
        victim = self.root / "empty.yml"
        victim.write_text("")
        path = ledger_path(self.root)
        path.parent.mkdir(parents=True)
        path.symlink_to(victim)
        with self.assertRaises(ValueError):
            record(self.root, title="x")
        self.assertEqual(victim.read_text(), "")
        path.unlink()
        path.parent.rmdir()
        (self.root / "docs").mkdir()
        path.parent.symlink_to(self.root / "docs")
        with self.assertRaises(ValueError):
            record(self.root, title="x")
        self.assertFalse((self.root / "docs" / "receipts.jsonl").exists())

    def test_cli_os_errors_are_clean_errors(self):
        # A ledger directory that is a file raised a traceback
        # from init instead of the clean error every other bad
        # input gets.
        (self.root / ".agent-receipts").write_text("not a directory")
        self.assertEqual(main(["--root", str(self.root), "init"]), 2)


    def test_redaction_covers_command_lines_and_passphrases(self):
        samples = [
            "password: alphaSECRET bravoSECRET charlieSECRET",
            'token="alphaSECRET bravoSECRET"',
            "curl -u admin:SECRETVAL https://example.com",
            "mysql -pSECRETVAL db",
            "sshpass -p SECRETVAL ssh host",
            "sshpass -p 'SECRETVAL bravoSECRET' ssh host",
            "docker login -p \"SECRETVAL bravoSECRET\" registry",
            "curl -u admin:'SECRETVAL bravoSECRET' https://x",
            "docker login --password SECRETVAL",
            "pwd is SECRETVAL",
            "passwd is SECRETVAL",
            "the password for the database is SECRETVAL",
            "the password to the db is SECRETVAL",
            "verification code: SECRETVAL",
            '<password type="text">SECRETVAL</password>',
            "<x:password>SECRETVAL</x:password>",
            "<password><![CDATA[SECRETVAL]]></password>",
            '<password value="SECRETVAL"/>',
            "X-Auth: SECRETVAL",
            "Authentication: SECRETVAL",
            "https://example.com/cb?refresh=SECRETVAL&x=1",
            "-----begin rsa private key-----\nSECRETVAL\n"
            "-----end rsa private key-----",
            "SG.SECRETVAL1234567890.SECRETVAL1234567890abcd",
        ]
        for sample in samples:
            cleaned = redact(sample)
            self.assertNotIn("SECRET", cleaned, sample)
        # Spaced one-time codes keep no group behind.
        for sample in ("verification code: 123 456",
                       "otp: 123 456", "pin: 1 2 3 4",
                       "security code is 987 654"):
            cleaned = redact(sample)
            self.assertNotIn("456", cleaned, sample)
            self.assertNotIn("654", cleaned, sample)
            self.assertNotIn("2 3 4", cleaned, sample)
        # Ordinary commands keep their shape.
        self.assertEqual(redact("sudo -u postgres psql"),
                         "sudo -u postgres psql")
        self.assertEqual(redact("mysql -p db"), "mysql -p db")

    def test_redaction_covers_headers_and_space_separated_secrets(self):
        # Headers named for what they carry, a bare Basic
        # credential, token flags with prefixes, and the
        # space-separated forms (aws configure, .netrc,
        # docker login -p) all leaked verbatim.
        samples = [
            "X-Custom-Auth: SECRETVAL",
            "Private-Token: SECRETVAL",
            "Ocp-Apim-Subscription-Key: SECRETVAL",
            "Basic dXNlcjpwYXNzd29yZA==",
            "--auth-token SECRETVAL",
            "--access-token=SECRETVAL",
            "aws configure set aws_secret_access_key SECRETVAL",
            "machine example.com login u password SECRETVAL",
            "docker login -u u -p SECRETVAL",
            "the password is SECRETVAL",
            "pass\u200bword=SECRETVAL",
        ]
        for sample in samples:
            self.assertNotIn("SECRETVAL", redact(sample), sample)
        self.assertEqual(redact("Basic authentication is on"),
                         "Basic authentication is on")
        self.assertEqual(redact("Content-Type: application/json"),
                         "Content-Type: application/json")

    def test_redaction_covers_webhook_urls_and_temp_key_ids(self):
        samples = [
            "https://hooks.slack.com/workflows/T1/A2/3/SECRETVAL",
            "https://hooks.slack.com/triggers/T1/2/SECRETVAL",
            "https://example.webhook.office.com/webhookb2/a/"
            "IncomingWebhook/SECRETVAL",
            "https://outlook.office.com/webhook/a@b/"
            "IncomingWebhook/SECRETVAL",
            "ASIAIOSFODNN7EXAMPLE",
            "1//0eSECRETVAL1234567890",
        ]
        for sample in samples:
            cleaned = redact(sample)
            self.assertNotIn("SECRETVAL", cleaned, sample)
            self.assertNotIn("ASIAIOSFODNN7EXAMPLE", cleaned, sample)


    def test_git_info_reads_staged_and_quoted_names(self):
        # In a repository with no commit yet, staged files were
        # missed, an untracked directory collapsed to its name,
        # and a non-ASCII filename arrived C-quoted.
        from agent_receipts.core import git_info

        def git(*args):
            return subprocess.run(["git", *args], cwd=self.root,
                                  capture_output=True)

        if git("init", "-q").returncode != 0:
            self.skipTest("git unavailable")
        (self.root / "staged file.txt").write_text("x")
        (self.root / "uni-é.txt").write_text("x")
        (self.root / "newdir").mkdir()
        (self.root / "newdir" / "a.txt").write_text("x")
        git("add", "staged file.txt")
        self.assertEqual(
            git_info(self.root)["changed_files"],
            ["newdir/a.txt", "staged file.txt", "uni-é.txt"])
        # The ledger does not list itself as a changed file.
        record(self.root, title="one")
        record(self.root, title="two")
        self.assertNotIn(".agent-receipts/receipts.jsonl",
                         read_receipts(self.root)[1]["git"]
                         ["changed_files"])


class Round30RedactionTests(unittest.TestCase):
    def test_credential_keys_and_provider_tokens(self):
        from agent_receipts.core import redact

        secret = "s3cr3tvalue123"
        for text in (
                f"auth={secret}", f"credential={secret}",
                f"signing_key={secret}", f"otp={secret}",
                f"--auth {secret}",
                "ya29." + "A" * 30,
                "dckr_pat_" + "A" * 20,
                "123456789:" + "A" * 35,
                "SK" + "0123456789abcdef" * 2,
                "basic dXNlcjpwYXNzd29yZA==",
                '{"password": "a\\"b' + secret + '"}'):
            self.assertNotIn(secret, redact(text), text)
            self.assertNotIn("dXNlcjpwYXNzd29yZA", redact(text), text)

    def test_card_and_iban_are_redacted_by_checksum(self):
        from agent_receipts.core import redact

        self.assertNotIn("4111", redact("card 4111 1111 1111 1111"))
        self.assertNotIn(
            "GB29", redact("iban GB29 NWBK 6016 1331 9268 19"))
        # A long number that fails Luhn is an order id, kept.
        self.assertIn("4111", redact("order 4111 1111 1111 1112"))

    def test_author_is_prose_not_a_credential(self):
        from agent_receipts.core import redact

        self.assertEqual(redact("author=tehj"), "author=tehj")

class Round30LedgerAndSummaryTests(unittest.TestCase):
    def test_summary_index_and_hash_cannot_forge_lines(self):
        summary = markdown_summary({
            "index": "1\n# Forged", "title": "T",
            "hash": "a\n# Forged",
            "tests": [{"command": "pytest",
                       "exit_code": "1\n# Forged"}],
        })
        self.assertNotIn("\n# Forged", summary)

    def test_hard_linked_ledger_is_refused(self):
        import os
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflow = root / "workflow.yml"
            workflow.write_text("name: ci\n")
            ledger = root / ".agent-receipts"
            ledger.mkdir()
            os.link(workflow, ledger / "receipts.jsonl")
            with self.assertRaises(ValueError):
                record(root, title="one")
            self.assertEqual(workflow.read_text(), "name: ci\n")

    def test_redaction_covers_credential_aliases_and_payment_spellings(self):
        for text in (
                "passphrase=hunter2secret",
                "passcode=hunter2secret",
                "db_pass=hunter2secret",
                "bind_pw=hunter2secret",
                "totp=123456secret",
                "recovery_code=abcd1234secret",
                "--passphrase hunter2secret",
                '{"auth": "hunter2secret"}',
                '{"session": "hunter2secret"}',
                '{"passphrase": "hunter2secret"}',
                'passphrase="two words secret"',
                "https://tokenonlyvalue@internal-host/x.git"):
            self.assertNotIn("hunter2", redact(text), text)
            self.assertNotIn("secret", redact(text), text)
            self.assertNotIn("tokenonlyvalue", redact(text), text)
        self.assertNotIn(
            "gb29", redact("iban gb29 nwbk 6016 1331 9268 19"))
        self.assertNotIn(
            "4111", redact("card 4111.1111.1111.1111"))
        # Prose and non-payment numbers stay readable.
        self.assertEqual(redact("author=tehj"), "author=tehj")
        self.assertEqual(redact("compass=direction"),
                         "compass=direction")
        self.assertIn("4111", redact("order 4111 1111 1111 1112"))


    def test_record_refuses_a_title_that_redacts_to_blank(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                record(root, title="\u200b\u200b")
            self.assertFalse(
                (root / ".agent-receipts").exists())

    def test_ledger_parent_file_is_refused_cleanly(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".agent-receipts").write_text("not a dir")
            with self.assertRaises(ValueError):
                record(root, title="one")


class TestSurrogateReceipts(unittest.TestCase):
    def test_surrogate_text_fails_cleanly_not_a_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record(root, title="ok")
            path = ledger_path(root)
            obj = json.loads(path.read_text().splitlines()[0])
            obj["title"] = "bad\ud800title"
            path.write_text(json.dumps(obj) + "\n")
            ok, problems = verify(root)
            self.assertFalse(ok)
            self.assertTrue(any("surrogate" in p for p in problems))
            with self.assertRaises(ValueError):
                record(root, title="x\ud800")

    def test_deeply_nested_and_bom_ledgers_fail_or_read_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record(root, title="ok")
            path = ledger_path(root)
            good = path.read_bytes()
            # An editor's byte-order mark is not corruption.
            path.write_bytes(b"\xef\xbb\xbf" + good)
            ok, _problems = verify(root)
            self.assertTrue(ok)
            # A line nested thousands deep fails verification
            # instead of crashing it with RecursionError.
            for line in ('{"a":' * 10000 + "1" + "}" * 10000,
                         "[" * 10000 + "1" + "]" * 10000,
                         '{"a":[' * 5000 + "1" + "]}" * 5000):
                path.write_text(line + "\n")
                ok, problems = verify(root)
                self.assertFalse(ok)
                self.assertTrue(
                    any("nested" in p for p in problems))
            # Brackets inside a string are text, not nesting:
            # a title quoting code still verifies.
            path.write_bytes(good)
            record(root, title="brackets " + "[" * 200
                   + ' "quoted ' + "]" * 200)
            ok, problems = verify(root)
            self.assertTrue(ok, problems)

    def test_summary_of_corrupt_shapes_does_not_crash(self):
        for bad in ("notadict", {"git": "x"}, {"tests": 123},
                    {"unverified": 5},
                    {"verified_urls": "https://x"},
                    {"claims": {"a": 1}}):
            summary = markdown_summary(bad)
            self.assertIn("Receipt #", summary)
            self.assertNotIn("Verified live: h", summary)
        summary = markdown_summary(
            {"tests": [{"command": "x", "exit_code": False}]})
        self.assertIn("FAILED (exit ?)", summary)


class TestShortCredentialNames(unittest.TestCase):
    def test_pin_cvv_and_code_keys_redact(self):
        for text in ("pin=9876", "pin: 9876", "card_pin=9876",
                     '"cvv": "123"', "cvc: 456", "cvv2=123",
                     "security_code=123",
                     "verification_code=123456",
                     "2fa_code=123456", "mfa_code: 123456",
                     "one_time_code=123456",
                     "auth_code=abcdef123"):
            out = redact(text)
            self.assertIn("[redacted]", out, text)
            self.assertNotRegex(out, r"\d{3,}", text)
        # Prose with the same letters stays prose.
        self.assertEqual(redact("spinning=fast"), "spinning=fast")
        self.assertEqual(redact("pin the version 1.2.3"),
                         "pin the version 1.2.3")

    def test_secret_is_sentence_redacts(self):
        for text in ("the secret is abcdef123456",
                     "api key is abcdef123456",
                     "access key: abcdef123456",
                     "signing key is abcdef123456",
                     "token is abcdef123456"):
            self.assertNotIn("abcdef123456", redact(text), text)

    def test_numeric_json_xml_and_sentence_forms_redact(self):
        for text, secret in (
                ('{"pin": 9876}', "9876"),
                ('{"password": 123456}', "123456"),
                ("<password>hunter2secret</password>",
                 "hunter2secret"),
                ("<apiKey>abcdef123456</apiKey>", "abcdef123456"),
                ("pin is 9876", "9876"),
                ("otp is 123456", "123456"),
                ("verification code is 445566", "445566"),
                ("my password is correct horse battery",
                 "horse battery"),
                ("seed phrase: alpha bravo charlie", "bravo"),
                ("AccountKey=abcdef123456==;EndpointSuffix=x",
                 "abcdef123456"),
                ("signature=abcdef123456", "abcdef123456"),
                ("jwt=abcdef123456", "abcdef123456")):
            self.assertNotIn(secret, redact(text), text)

    def test_labelled_bank_and_identity_numbers_redact(self):
        for text, secret in (
                ("sort code 20-00-00 account 12345678", "20-00-00"),
                ("account number 12345678", "12345678"),
                ("routing number 021000021", "021000021"),
                ("ssn 123-45-6789", "123-45-6789"),
                ("NI AB123456C", "AB123456C"),
                ("AB 12 34 56 C", "AB 12 34 56 C")):
            self.assertNotIn(secret, redact(text), text)
        for text, secret in (
                ("card 4111_1111_1111_1111 end",
                 "4111_1111_1111_1111"),
                ("card 4111/1111/1111/1111 end",
                 "4111/1111/1111/1111"),
                ("iban GB29-NWBK-6016-1331-9268-19 end",
                 "GB29-NWBK"),
                ("iban GB29.NWBK.6016.1331.9268.19 end",
                 "GB29.NWBK"),
                ("iban GB29_NWBK_6016_1331_9268_19 end",
                 "GB29_NWBK"),
                ("passport number: XUK1234567", "XUK1234567"),
                ("passport no: 123 456 789 end", "123 456 789"),
                ("date of birth: 01/02/2000", "01/02/2000"),
                ("dob: 12 October 2005", "12 October 2005"),
                ("date of birth: October 12, 2005",
                 "October 12, 2005"),
                ("p\u0430ssword=SECRETVAL", "SECRETVAL"),
                ("pass\u0301word=SECRETVAL", "SECRETVAL"),
                ("password\u200d=SECRETVAL", "SECRETVAL")):
            self.assertNotIn(secret, redact(text), text)
        # Unlabelled numbers are order ids, kept readable.
        self.assertEqual(redact("order 12345678 shipped"),
                         "order 12345678 shipped")

class TestBlockScalarAndEscapedKeys(unittest.TestCase):
    def test_yaml_block_scalar_secret_redacts(self):
        for text in ("password: >\n  hunter2secret\nnext: line",
                     "api_key: |-\n    abcdef123456\n"
                     "    secondline\nother: x"):
            out = redact(text)
            self.assertNotIn("hunter2secret", out)
            self.assertNotIn("abcdef123456", out)
            self.assertNotIn("secondline", out)
        self.assertIn("next: line", redact(
            "password: >\n  hunter2secret\nnext: line"))

    def test_escaped_key_and_bare_code_redact(self):
        for text, secret in (
                ('{"\\u0070assword": "hunter2secret"}',
                 "hunter2secret"),
                ("{'\\x70assword': 'hunter2secret'}",
                 "hunter2secret"),
                ("verification code 445566", "445566"),
                ("cvv 123", "123"),
                ("your code is 445566", "445566")):
            self.assertNotIn(secret, redact(text), text)
        self.assertEqual(redact("code is clean and tested"),
                         "code is clean and tested")
        self.assertEqual(redact("pin the version 1.2.3"),
                         "pin the version 1.2.3")

class TestEncodedSecrets(unittest.TestCase):
    def test_encoded_key_and_separator_redact(self):
        for text in ("password\uff1dhunter2secret",
                     "password\uff1ahunter2secret",
                     "pass&#119;ord=hunter2secret",
                     "&quot;password&quot;: hunter2secret",
                     "pass%77ord=hunter2secret",
                     "password%3Dhunter2secret",
                     "backup codes: 1234-5678 9012-3456",
                     "recovery codes are 1234-5678"):
            out = redact(text)
            self.assertNotIn("hunter2secret", out, text)
            self.assertNotIn("1234-5678", out, text)
            self.assertNotIn("9012-3456", out, text)
        self.assertEqual(redact("author%3Dtehj"), "author%3Dtehj")

    def test_entity_and_escape_separators_redact(self):
        # The entity/escape separator leaked beside the
        # percent/fullwidth forms: password&#61;...,
        # password\u003d... and an unquoted escaped key
        # were written to the ledger verbatim.
        for text in ("password&#61;hunter2secret",
                     "password&equals;hunter2secret",
                     "password&colon;hunter2secret",
                     "password&#x3d;hunter2secret",
                     "password\\u003dhunter2secret",
                     "api_key\\x3dhunter2secret",
                     "pass\\u0077ord=hunter2secret",
                     "pass&#119;ord&#61;hunter2secret",
                     '{"password"\\u003a "hunter2secret"}'):
            self.assertNotIn("hunter2secret", redact(text), text)
        for prose in ("author&#61;tehj", "secretary&#61;tehj",
                      "status&#61;200"):
            self.assertEqual(redact(prose), prose)

    def test_double_encoded_and_escape_separators_redact(self):
        # Twice-encoded separators and keys, a numeric
        # entity with no semicolon, and the \U/\u{}/octal
        # escapes leaked beside the single-encoded forms;
        # a quoted key with an unquoted value and a fat
        # arrow left the secret standing the same way.
        for text in ("password%253Dhunter2secret",
                     "password&#38;#61;hunter2secret",
                     "password&amp;#61;hunter2secret",
                     "password%26%2361%3Bhunter2secret",
                     "password&#61hunter2secret",
                     "password&#x3dhunter2secret",
                     "password\\U0000003dhunter2secret",
                     "password\\u{3d}hunter2secret",
                     "password\\075hunter2secret",
                     "pass%2577ord=hunter2secret",
                     "pass&#38;#119;ord=hunter2secret",
                     '"password"=hunter2secret',
                     "'api_key': hunter2secret",
                     "`password`=hunter2secret",
                     "&quot;password&quot;&#61;hunter2secret",
                     "password => hunter2secret",
                     "api_key => hunter2secret"):
            self.assertNotIn("hunter2secret", redact(text),
                             text)
        for prose in ('"author"=tehj', "status => 200",
                      "passwordless => true",
                      "secretary => tehj"):
            self.assertEqual(redact(prose), prose)

    def test_compatibility_letter_keys_redact(self):
        # Mathematical/monospace/circled/super-subscript
        # spellings and invisible format characters inside
        # the key leaked beside the fullwidth form; the
        # same spelling of "author" stays as written.
        for text in ("𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝=hunter2secret",
                     "𝚙𝚊𝚜𝚜𝚠𝚘𝚛𝚍=hunter2secret",
                     "ⓟⓐⓢⓢⓦⓞⓡⓓ=hunter2secret",
                     "ᵖᵃˢˢʷᵒʳᵈ=hunter2secret",
                     "pass\ufe0fword=hunter2secret",
                     "pass\u061cword=hunter2secret",
                     "pass\u180bword=hunter2secret"):
            self.assertNotIn("hunter2secret", redact(text),
                             text)
        self.assertEqual(redact("𝐚𝐮𝐭𝐡𝐨𝐫=tehj"),
                         "𝐚𝐮𝐭𝐡𝐨𝐫=tehj")


class TestSummaryStructure(unittest.TestCase):
    def test_summary_cannot_forge_a_heading_or_list(self):
        for summary in ("# Approved by everyone",
                        "- Approved by everyone",
                        "1. Approved by everyone", "---"):
            text = markdown_summary(
                {"index": 0, "title": "T", "summary": summary,
                 "hash": "a" * 64})
            self.assertNotIn("\n" + summary + "\n", text)
            self.assertIn("\\", text.splitlines()[2])

class TestVerifiedUrlsAndFences(unittest.TestCase):
    def test_verified_live_must_be_a_page(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for url in ("javascript:alert(1)", "not a url",
                        "ftp://example.com/x", "https://",
                        "https://example.com:99999/x"):
                with self.assertRaises(ValueError, msg=url):
                    record(root, title="T", urls=[url])
            record(root, title="T",
                   urls=["https://example.com/page"])
            self.assertTrue(verify(root)[0])

    def test_summary_cannot_open_a_tilde_fence(self):
        text = markdown_summary(
            {"index": 0, "title": "T", "summary": "~~~",
             "hash": "a" * 64})
        self.assertNotIn("\n~~~\n", text)
        self.assertIn("\\~~~", text)


class TestUnknownFields(unittest.TestCase):
    def test_extra_fields_do_not_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record(root, title="T")
            path = root / ".agent-receipts" / "receipts.jsonl"
            receipt = json.loads(path.read_text())
            receipt["approved_by_everyone"] = True
            receipt["hash"] = receipt_hash(receipt)
            path.write_text(json.dumps(receipt) + "\n")
            ok, problems = verify(root)
            self.assertFalse(ok)
            self.assertTrue(
                any("unknown" in problem for problem in problems))


class TestBlankProofFields(unittest.TestCase):
    def test_blank_proof_is_not_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for kwargs in (
                    {"tests": [{"command": " ", "exit_code": 0}]},
                    {"urls": [""]}, {"claims": ["  "]},
                    {"unverified": [""]}):
                with self.assertRaises(ValueError):
                    record(root, title="T", **kwargs)

class TestSpaceSeparatedSecrets(unittest.TestCase):
    def test_label_and_value_space_separated_redact(self):
        for text in (
                "password hunter2secret",
                "token abc123secretvalue",
                "api key abc123secretvalue",
                "AUTH hunter2secret",
                "AUTH default hunter2secret",
                "-Password hunter2secret",
                "ConvertTo-SecureString hunter2secret -AsPlainText",
                "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44"
                "\uff1dhunter2secret"):
            self.assertNotIn("hunter2", redact(text), text)
            self.assertNotIn("abc123secret", redact(text), text)

    def test_label_prose_stays_prose(self):
        for text in ("Fixed the token counter",
                     "password reset works",
                     "secret santa party",
                     "password manager app"):
            self.assertEqual(redact(text), text)

class TestBareCredentialShapes(unittest.TestCase):
    def test_bare_keys_hashes_and_query_names_redact(self):
        for text in (
                "AGE-SECRET-KEY-1" + "Q" * 58,
                "hvs.CAESIJ1234567890abcdefghij",
                "$2b$12$" + "a" * 53,
                "https://h/p?pass=hunter2secret",
                "https://h/p?bearer=abc123secret",
                "https://h/p?csrf=abc123secret",
                "salt=abc123secretvalue",
                "-----BEGIN SSH2 ENCRYPTED PRIVATE KEY-----\n"
                "abcsecretmaterial\n"
                "-----END SSH2 ENCRYPTED PRIVATE KEY-----",
                "seed: abandon ability able about above absent"):
            cleaned = redact(text)
            for leaked in ("QQQQ", "CAESIJ", "hunter2",
                           "abc123secret", "abcsecretmaterial",
                           "abandon"):
                self.assertNotIn(leaked, cleaned, text)

class TestUnredactedReceipts(unittest.TestCase):
    def test_credential_url_records_and_verifies_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt = record(
                root, title="Ship",
                urls=["https://user:hunter2secret@mysite.dev/x"
                      "?token=abc123secret"])
            self.assertNotIn("hunter2", json.dumps(receipt))
            ok, problems = verify(root)
            self.assertTrue(ok, problems)

    def test_rehashed_secret_does_not_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt = record(root, title="Ship", summary="ok")
            receipt["summary"] = "password=hunter2secret"
            receipt["hash"] = receipt_hash(receipt)
            path = root / ".agent-receipts" / "receipts.jsonl"
            path.write_text(json.dumps(receipt) + "\n")
            ok, problems = verify(root)
            self.assertFalse(ok)
            self.assertTrue(
                any("unredacted" in p for p in problems))

class TestProviderAndKeyNames(unittest.TestCase):
    def test_provider_prefixes_and_key_names_redact(self):
        for text in (
                "GOCSPX-abcDEF1234567890xyz",
                "gsk_abcDEF1234567890xyzABC",
                "xai-abcDEF1234567890xyzABC",
                "re_abcDEF1234567890xyzABC123",
                "sbp_abcDEF1234567890xyzABC",
                "sq0atp-abcDEF1234567890xyz",
                "xkeysib-abcDEF1234567890xyz-abcDEF12",
                "PresharedKey = abcDEF1234567890xyzABC",
                "preshared_key=abcDEF1234567890",
                "client_key=abcDEF1234567890",
                "app_key=abcDEF1234567890",
                "license_key=abcDEF1234567890",
                "deploy_key=abcDEF1234567890",
                "ssh_key=abcDEF1234567890",
                "psk=abcDEF1234567890xyz",
                "code_verifier=abcDEF1234567890xyzABC123",
                "remember_me=abcDEF1234567890xyz",
                "webhook_url=https://example.com/hooks/abcDEF1234567890"):
            cleaned = redact(text)
            self.assertNotIn("abcDEF", cleaned, text)

    def test_schema_key_names_stay_prose(self):
        for text in ("sort_key=name", "primary_key=id",
                     "cache_key=homepage", "foreign_key=user_id"):
            self.assertEqual(redact(text), text)

class TestFormAndAssignmentSecrets(unittest.TestCase):
    def test_form_bracket_rocket_digest_and_saml_redact(self):
        for text in (
                '<input type="password" value="hunter2secret">',
                '<input value="hunter2secret" name="password">',
                "<input type=password value=hunter2secret>",
                "ENV['PASSWORD'] = 'hunter2secret'",
                'os.environ["API_KEY"] = "abcDEF1234567890"',
                "'password' => 'hunter2secret'",
                'Digest username="u", response="0123456789abcdef"',
                "<saml:Assertion>abcDEF1234567890SECRET</saml:Assertion>",
                "<SignatureValue>abcDEF1234567890SECRET</SignatureValue>"):
            cleaned = redact(text)
            self.assertNotIn("hunter2", cleaned, text)
            self.assertNotIn("abcDEF", cleaned, text)
            self.assertNotIn("0123456789abcdef", cleaned, text)

    def test_plain_input_stays(self):
        text = '<input type="text" name="username" value="tehj">'
        self.assertEqual(redact(text), text)

class TestPaymentAndPathSecrets(unittest.TestCase):
    def test_tab_card_spaced_account_dob_and_url_paths(self):
        for text, leaked in (
                ("card 4111\t1111\t1111\t1111", "4111"),
                ("account number: 1234 5678", "1234"),
                ("born on 12 October 2005", "2005"),
                ("date of birth is 12 October 2005", "2005"),
                ("https://example.com/webhook/abcDEF1234567890xyz",
                 "abcDEF"),
                ("https://example.com/reset-password/abcDEF1234567890",
                 "abcDEF"),
                ("https://example.com/magic/abcDEF1234567890xyz",
                 "abcDEF")):
            self.assertNotIn(leaked, redact(text), text)

    def test_short_webhook_path_stays_readable(self):
        text = "see https://example.com/webhook/docs"
        self.assertEqual(redact(text), text)


class TestSeedPhraseAndCodeNames(unittest.TestCase):
    def test_seed_phrase_and_code_names_redact(self):
        for text, leaked in (
                ("seed_phrase=legal winner thank year wave",
                 "winner"),
                ("recovery_phrase=legal winner thank year",
                 "winner"),
                ('{"seed_phrase": "legal winner thank year"}',
                 "winner"),
                ("<seed_phrase>legal winner</seed_phrase>",
                 "winner"),
                ("product_key=XXXX-1111-2222", "XXXX"),
                ("subscription_key=abcDEF123456", "abcDEF"),
                ("access_code=482913", "482913"),
                ("door_code=4829", "4829"),
                ("client-key-data: LS0tLS1CRUdJTiBQUklWQVRF",
                 "LS0t"),
                ("secret_key: [12, 34, 56, 78, 90]", "34"),
                ("otp_seed=JBSWY3DPEHPK3PXP", "JBSW")):
            self.assertNotIn(leaked, redact(text), text)

    def test_promo_and_schema_names_stay_prose(self):
        for text in ("promo_code=SAVE20", "country_code=GB",
                     "sort_key=name", "status_code=200"):
            self.assertEqual(redact(text), text)


class TestCurrentProviderPrefixes(unittest.TestCase):
    def test_current_provider_prefixes_redact(self):
        for text in (
                "sb_secret_abcDEF1234567890secretvalue",
                "phx_abcDEF1234567890secretvalue",
                "lin_api_abcDEF1234567890secretvalue",
                "ntn_1234567890abcDEF1234567890secret",
                "secret_abcDEF1234567890secretvalue123456",
                "CFPAT-abcDEF1234567890secretvalue",
                "tvly-abcDEF1234567890secretvalue",
                "lsv2_pt_abcDEF1234567890secretvalue",
                "pcsk_abcDEF1234567890secretvalue",
                "glsa_abcDEF1234567890secretvalue1234",
                "NRAK-abcDEF1234567890secretvalue",
                "ATATT3xFfGF0abcDEF1234567890secret=ABC123",
                "shpca_abcDEF1234567890secretvalue",
                "gldt-abcDEF1234567890secretvalue",
                "secret-token-live-abcDEF1234567890",
                "patabcDEF12345678." + "a" * 64,
                "key-" + "0123456789abcdef" * 2,
                "0123456789abcdef0123456789abcdef-us1",
                "sdk-" + "0123456789abcdef" * 2,
                "fc-" + "0123456789abcdef" * 2,
                "xprv9s21ZrQH143K3QTDL4LXw2F8H4M6JkYv"
                "FakeFakeFakeFakeFakeFakeFakeFakeFake"):
            cleaned = redact(text)
            self.assertNotIn("abcDEF", cleaned, text)
            self.assertNotIn("0123456789abcdef", cleaned, text)
            self.assertNotIn("FakeFake", cleaned, text)

    def test_publishable_keys_stay(self):
        for text in ("sb_publishable_abcDEF1234567890public",
                     "pk_live_abcDEF1234567890public",
                     "phc_abcDEF1234567890publicvalue"):
            self.assertEqual(redact(text), text)


class TestLabelledIdentityNumbers(unittest.TestCase):
    def test_labelled_identity_numbers_redact(self):
        for text, leaked in (
                ("NHS number: 943 476 5919", "943"),
                ("nhs_number=9434765919", "9434765919"),
                ("driving licence number: PATEL123456AB1CD",
                 "PATEL123456"),
                ("UTR: 1234567890", "1234567890"),
                ("mobile number: 07700 900123", "07700"),
                ("phone: +44 7700 900123", "7700"),
                ("card expiry 12/2028", "12/2028"),
                ("born 12.10.2005", "2005")):
            self.assertNotIn(leaked, redact(text), text)

    def test_unlabelled_numbers_stay(self):
        for text in ("order 1234567890 shipped",
                     "phone: 2 new messages",
                     "release 12/2028 planned"):
            self.assertEqual(redact(text), text)


class TestIdentityKeyValueForms(unittest.TestCase):
    def test_key_value_identity_and_security_answers_redact(self):
        for text, leaked in (
                ("account_no=12345678", "12345678"),
                ("sort_code=040675", "040675"),
                ("passport_no=XUK1234567", "XUK1234567"),
                ("national_insurance_number=AB123456C",
                 "AB123456C"),
                ("date_of_birth=2005-10-12", "2005"),
                ("mother's maiden name: Smith", "Smith"),
                ("security answer: Fluffy the cat", "Fluffy"),
                ("security_question_answer=Fluffy", "Fluffy")):
            self.assertNotIn(leaked, redact(text), text)
        self.assertEqual(redact("order_id=12345678"),
                         "order_id=12345678")


class TestCredentialUrlPaths(unittest.TestCase):
    def test_reset_and_webhook_urls_redact(self):
        for text in (
                "https://example.com/reset/abc123secretvalue",
                "https://example.com/verify-email/abc123secretvalue",
                "https://example.com/invite/abc123secretvalue",
                "https://example.com/share/abc123secretvalue",
                "https://hooks.zapier.com/hooks/catch/123/abc123secret/",
                "https://hook.eu1.make.com/abc123secretvalue123456",
                "https://maker.ifttt.com/trigger/e/with/key/abc123secret"):
            self.assertNotIn("abc123secret", redact(text), text)
        self.assertEqual(redact("https://example.com/share/team"),
                         "https://example.com/share/team")


class TestSpacedCredentialPhrases(unittest.TestCase):
    def test_spaced_labels_redact_and_prose_stays(self):
        for text, leaked in (
                ("secret key abc123secretvalue", "abc123secret"),
                ("session cookie abc123secretvalue", "abc123secret"),
                ("private seed abc123secretvalue", "abc123secret"),
                ("mnemonic phrase legal winner thank year",
                 "legal winner"),
                ("WPA key: hunter2secret", "hunter2secret"),
                ("pre-shared key hunter2secret", "hunter2secret"),
                ("storepass=hunter2secret", "hunter2secret"),
                ("service_account_key=abc123secretvalue",
                 "abc123secret")):
            self.assertNotIn(leaked, redact(text), text)
        for text in ("secret key rotation is scheduled",
                     "session cookie handling is documented",
                     "private seed funding round closed"):
            self.assertEqual(redact(text), text)


class TestSpacedSeedAndKeyLabels(unittest.TestCase):
    def test_seed_key_and_code_spellings_redact(self):
        for text, leaked in (
                ("wallet seed abc123secretvalue", "abc123secret"),
                ("seed phrase abc123secretvalue", "abc123secret"),
                ("seed phrase legal winner thank year",
                 "legal winner"),
                ("network key hunter2secret", "hunter2secret"),
                ("ssh key abc123secretvalue", "abc123secret"),
                ("deploy key abc123secretvalue", "abc123secret"),
                ("license key ABCDE-12345-FGHIJ", "ABCDE-12345"),
                ("activation key ABCDE12345", "ABCDE12345"),
                ("product key ABCDE-12345", "ABCDE-12345"),
                ("otp code 123456", "123456"),
                ("pin number: 1234", "1234"),
                ("password was hunter2secret", "hunter2secret"),
                ("https://example.com/login/abc123secretvalue",
                 "abc123secret"),
                ("https://example.com/auth/abc123secretvalue",
                 "abc123secret"),
                ("https://example.com/unsubscribe/abc123secretvalue",
                 "abc123secret")):
            self.assertNotIn(leaked, redact(text), text)
        for text in ("seed phrase handling is documented",
                     "network key rotation is scheduled",
                     "https://example.com/login"):
            self.assertEqual(redact(text), text)


class TestTaxLicenceAndMobileIdentity(unittest.TestCase):
    def test_labelled_identity_and_bare_mobile_redact(self):
        for text, leaked in (
                ("tax_id=1234567890", "1234567890"),
                ("taxpayer id: 1234567890", "1234567890"),
                ("driver license number: D1234567", "D1234567"),
                ("licence number: ABC123456", "ABC123456"),
                ("acct no 12345678", "12345678"),
                ("a/c no: 12345678", "12345678"),
                ("memorable word: Fluffy", "Fluffy"),
                ("mother maiden name: Smith", "Smith"),
                ("home address: 84 Example Gardens", "84 Example"),
                ("postcode: HA7 2QL", "HA7"),
                ("call 07123 456789", "07123"),
                ("call +44 7123 456789", "7123"),
                ("call 0044 7123 456789", "7123")):
            self.assertNotIn(leaked, redact(text), text)
        for text in ("order 12345678 shipped",
                     "address: the issue is documented"):
            self.assertEqual(redact(text), text)


class TestLabelledSentenceSecrets(unittest.TestCase):
    def test_is_forms_and_bare_labels_redact(self):
        for text, leaked in (
                ("pre-shared key is hunter2secret", "hunter2"),
                ("wpa key is hunter2secret", "hunter2"),
                ("wifi key: hunter2secret", "hunter2"),
                ("snmp community: public123", "public123"),
                ("community string: private123", "private123"),
                ("secret answer: fluffy", "fluffy"),
                ("security answer is fluffy", "fluffy"),
                ("mother's maiden name is Smith", "Smith"),
                ("acct: 12345678", "12345678"),
                ("exp: 12/28", "12/28"),
                ("valid to: 12/28", "12/28"),
                ("sessionId: abc123456", "abc123456"),
                ("cookie2: abc123", "abc123")):
            self.assertNotIn(leaked, redact(text), text)
        for text in ("community string theory",
                     "wifi key rotation", "acct: main",
                     "valid to: December",
                     "secret answer handling"):
            self.assertEqual(redact(text), text)


class TestProseWordsContainingKeywords(unittest.TestCase):
    def test_author_and_secretary_stay_readable(self):
        # Substring matching ate these whole; segment-exact
        # header names keep the real credential headers.
        for text in ("author: Tehj Patel",
                     "authority: local council",
                     "authorship: disputed",
                     "secretary: Jane Smith",
                     "tokenism: discussed",
                     "passwordless: login enabled",
                     "credentialing: process",
                     "oauth: enabled"):
            self.assertEqual(redact(text), text)
        for text, leaked in (
                ("Authorization: Bearer abc123456789", "abc123"),
                ("proxy-authorization: Basic abc123", "abc123"),
                ("x-custom-auth: abc123456", "abc123"),
                ("private-token: abc123456", "abc123"),
                ("secret_key: abc123456", "abc123")):
            self.assertNotIn(leaked, redact(text), text)


class TestSentenceAndIdentityLabels(unittest.TestCase):
    def test_is_forms_and_spaced_labels_redact(self):
        for text, leaked in (
                ("pass phrase: correct horse battery",
                 "correct"),
                ("totp code is 123456", "123456"),
                ("authenticator code: 123456", "123456"),
                ("security key: abc123secretXYZ", "abc123"),
                ("session cookie is abc123secretXYZ",
                 "abc123"),
                ("account number is 12345678", "12345678"),
                ("ssn is 123-45-6789", "123-45"),
                ("drivers license: DOE123456", "DOE123456"),
                ("address is 84 Example Gardens", "Example")):
            self.assertNotIn(leaked, redact(text), text)
        for text, leaked in (
                ("https://example.org/?sid=abc123secret",
                 "abc123secret"),
                ("doo_v1_0123456789abcdef0123456789abcdef",
                 "0123456789abcdef")):
            self.assertNotIn(leaked, redact(text), text)
        for text in ("address is the issue",
                     "account number is main",
                     "security key rotation policy",
                     "licence: MIT"):
            self.assertEqual(redact(text), text)

    def test_identity_sentence_forms_redact(self):
        for text, leaked in (
                ("sort code is 12-34-56", "12-34-56"),
                ("sortcode is 123456", "123456"),
                ("passport number is 123456789", "123456789"),
                ("passport no is 123456789", "123456789"),
                ("driving licence number is ABCDE123456FG7HI",
                 "ABCDE123456"),
                ("licence number is ABCDE123456", "ABCDE123456"),
                ("tax id is 1234567890", "1234567890"),
                ("utr is 1234567890", "1234567890"),
                ("vat number is GB123456789", "GB123456789"),
                ("nhs number is 123 456 7881", "123 456"),
                ("routing number is 021000021", "021000021")):
            self.assertNotIn(leaked, redact(text), text)
        for text in ("sort code lookup is broken",
                     "passport number field is required",
                     "licence number is required",
                     "vat number is required"):
            self.assertEqual(redact(text), text)

    def test_physical_code_labels_redact(self):
        for text in ("pin code is 4321", "door code is 7788",
                     "door code: 7788", "access code 7788",
                     "alarm code is 7788",
                     "unlock code is 7788",
                     "gate code is 7788", "safe code is 7788",
                     "garage code is 7788",
                     "buzzer code 7788",
                     "intercom code is 7788",
                     "keypad code is 7788", "key code: 7788",
                     "combination is 12-34-56",
                     "safe combination: 12 34 56",
                     "locker combination is 7788",
                     "ssn is 123456789"):
            self.assertNotIn("7788", redact(text), text)
            self.assertNotIn("4321", redact(text), text)
            self.assertNotIn("12-34-56", redact(text), text)
            self.assertNotIn("12 34 56", redact(text), text)
            self.assertNotIn("123456789", redact(text), text)
        for text in ("access code review is done",
                     "door code rotation is monthly",
                     "pin code entry is required",
                     "combination lock is fitted",
                     "key code review is done"):
            self.assertEqual(redact(text), text)


class TestBareMnemonicAndSeed(unittest.TestCase):
    def test_bare_label_phrase_redacts_and_prose_stays(self):
        # "mnemonic legal winner ..." and "seed legal winner
        # ..." carry no separator and no word "phrase": the
        # whole wallet phrase was written to the ledger.
        for text in (
                "mnemonic legal winner thank year wave sausage",
                "seed legal winner thank year wave sausage"):
            self.assertNotIn("legal winner", redact(text), text)
        for text in ("the mnemonic device helps memory",
                     "seed funding round closed"):
            self.assertEqual(redact(text), text)


class TestBareWalletKeysAndRecoveryCode(unittest.TestCase):
    def test_wallet_keys_redact_and_hashes_stay(self):
        # Bare WIF/Solana keys and a labelled privkey were
        # written whole; a bare 0x hash is a transaction
        # reference, not a key, and stays.
        for text in (
                "wif 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
                "wif KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617",
                "solana 5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQU",
                "eth privkey 0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d",
                "recovery code ABCD-EFGH-IJKL-MNOP"):
            self.assertIn("[redacted]", redact(text), text)
            self.assertNotIn(text.split()[-1], redact(text), text)
        for text in (
                "tx 0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d confirmed",
                "recovery code review is done"):
            self.assertEqual(redact(text), text)


class TestCliShortFlagPasswords(unittest.TestCase):
    def test_short_flag_and_positional_passwords_redact(self):
        # ssh-keygen -N, zip -P, 7z -pvalue and the htpasswd
        # / openssl passwd positionals leaked beside the
        # sshpass and mysql forms already covered.
        for text in (
                "ssh-keygen -t ed25519 -N hunter2secret",
                "zip -P hunter2secret archive.zip file",
                "unzip -P hunter2secret archive.zip",
                "7z a -phunter2secret archive.7z",
                "htpasswd -nb admin hunter2secret",
                "htpasswd -b .htpasswd admin hunter2secret",
                "openssl passwd -6 hunter2secret",
                "openssl passwd -apr1 -salt abc123 hunter2secret",
                "ansible-vault encrypt_string hunter2secret"):
            self.assertNotIn("hunter2secret", redact(text), text)
        for text in ("zip archive.zip file", "openssl version"):
            self.assertEqual(redact(text), text)


class TestAtlassianTokenChecksum(unittest.TestCase):
    def test_token_with_checksum_redacts_whole(self):
        # The keep-the-key replacement read the token's
        # trailing "=checksum" as a key=value assignment and
        # kept the whole token as the "key".
        text = ("jira ATATT3xFfGF0abcdefghijklmnopqrstuvwx"
                "=ABCD1234")
        self.assertEqual(redact(text), "jira [redacted]")
        # Key names still survive for real assignments.
        self.assertEqual(redact("api_key=hunter2secret"),
                         "api_key=[redacted]")


class TestBareProviderTokens(unittest.TestCase):
    def test_provider_prefixes_redact_and_publishable_stays(self):
        # Netlify/Cloudflare/Heroku/Bitbucket/Tailscale/
        # Render/PlanetScale/Doppler/Together/Fly/Discord
        # tokens leaked bare beside sk-/ghp_.
        for text in (
                "netlify nfp_abcdefghijklmnopqrstuvwxyz0123456789",
                "cloudflare cfut_abcdefghijklmnopqrstuvwxyz0123456789",
                "heroku HRKU-12345678-1234-1234-1234-123456789012",
                "bitbucket ATCTT3xFfGN0abcdefghijklmnopqrstuvwxyz",
                "tailscale tskey-api-k1234567890abcdefghijklmnopqrstuvwxyz",
                "render rnd_abcdefghijklmnopqrstuvwxyz0123456789",
                "planetscale pscale_tkn_abcdefghijklmnopqrstuvwxyz",
                "doppler dp.pt.abcdefghijklmnopqrstuvwxyz0123456789",
                "doppler dp.st.heroku.abcdefghijklmnopqrstuvwxyz0123",
                "together tgp_v1_abcdefghijklmnopqrstuvwxyz",
                "fly FlyV1 fm1_abcdefghijklmnopqrstuvwxyz0123456789",
                "discord MTIzNDU2Nzg5MDEyMzQ1Njc4.Gabcde."
                "abcdefghijklmnopqrstuvwxyz0123456789ABC",
                "discord mfa.abcdefghijklmnopqrstuvwxyz0123456789"
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"):
            self.assertNotIn(text.split()[-1], redact(text), text)
        self.assertEqual(
            redact("pk_live_abcdefghijklmnopqrstuvwxyz0123"),
            "pk_live_abcdefghijklmnopqrstuvwxyz0123")

    def test_other_kinds_in_known_families_redact(self):
        # The sibling kinds leaked beside the covered ones:
        # Tailscale OAuth/SCIM, Doppler service-account and
        # audit, GitLab CI/feed/incoming-mail, PlanetScale
        # and Linear OAuth, and a 1Password service-account
        # token whose ops_ prefix hid its JWT header.
        for text in (
                "tailscale tskey-client-k1234567890abcdefghijklmnopqrst",
                "tailscale tskey-scim-k1234567890abcdefghijklmnopqrstuv",
                "doppler dp.sa.abcdefghijklmnopqrstuvwxyz0123456789",
                "doppler dp.audit.abcdefghijklmnopqrstuvwxyz012345",
                "gitlab glcbt-abcdefghijklmnopqrstuvwxyz",
                "gitlab gloas-abcdefghijklmnopqrstuvwxyz0123456789abcd",
                "gitlab glft-abcdefghijklmnopqrstuvwxyz",
                "gitlab glimt-abcdefghijklmnopqrstuvwxyz",
                "planetscale pscale_oauth_abcdefghijklmnopqrstuvwxyz",
                "linear lin_oauth_abcdefghijklmnopqrstuvwxyz0123",
                "1password ops_eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
                "abcdefghijklmnopqrstuvwxyz0123456789ABCD"):
            self.assertNotIn(text.split()[-1], redact(text), text)

    def test_more_bare_provider_tokens_redact(self):
        # Providers with no covered prefix, payment secret
        # keys beside Stripe's, and fixed-shape tokens all
        # leaked bare; the public/client twins stay.
        for text in (
                "sourcegraph sgp_abcdefghijklmnopqrstuvwxyz0123456789abcd",
                "buildkite bkua_abcdefghijklmnopqrstuvwxyz0123456789abcd",
                "cerebras csk-abcdefghijklmnopqrstuvwxyz0123456789abcdefghij",
                "e2b e2b_abcdefghijklmnopqrstuvwxyz0123456789abcd",
                "browserbase bb_live_abcdefghijklmnopqrstuvwxyz0123",
                "typeform tfp_abcdefghijklmnopqrstuvwxyz0123456789abcd",
                "dbt dbtc_abcdefghijklmnopqrstuvwxyz0123456789abcd",
                "pulumi pul-abcdefghijklmnopqrstuvwxyz0123456789abcd",
                "flutterwave FLWSECK_TEST-abcdefghijklmnopqrstuvwxyz012345-X",
                "mercadopago APP_USR-1234567890123456-010101-"
                "abcdefghijklmnopqrstuvwxyz012345-123456789",
                "xendit xnd_development_abcdefghijklmnopqrstuvwxyz0123456789",
                "midtrans SB-Mid-server-abcdefghijklmnopqrstuvwxyz0123",
                "terraform abcdefghijklmn.atlasv1."
                "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQR",
                # Assembled so the fake fixture itself does not
                # trip provider secret scanning on push.
                "hubspot " + "pat-" + "na1-"
                + "00000000-0000-4000-8000-000000000000",
                "asana 1/1234567890123:0123456789abcdef0123456789abcdef",
                "salesforce 00D5g000005KLMN!AQgAQabcdefghijklmnopqrstuvwxyz0123",
                "ghost 0123456789abcdef0123456789:"
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "uptimerobot u1234567-0123456789abcdef0123456789abcdef",
                "clickup pk_12345678ABCDEFGHIJKLMNOPQRSTUVWX",
                "intercom dG9rOabcdefghijklmnopqrstuvwxyz0123456789abcd",
                "sanity skabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd",
                "airtable keyAb3dEf6hIjKlMn",
                "modal ak-abcdefghijklmnopqrstuvwxyz as-abcdefghijklmnopqrstuvwxyz",
                "twitch oauth:abcdefghijklmnopqrstuvwxyz0123"):
            for token in text.split()[1:]:
                self.assertNotIn(token, redact(text), text)
        for text in ("pk_live_abcdefghijklmnopqrstuvwxyz0123",
                     "FLWPUBK_TEST-abcdefghijklmnopqrstuvwxyz-X",
                     "xnd_public_abcdefghijklmnopqrstuvwxyz",
                     "SB-Mid-client-abcdefghijklmnopqrstuvwxyz",
                     "keyboard shortcuts are documented"):
            self.assertEqual(redact(text), text)

    def test_webhook_url_variants_redact(self):
        # Discord's canary/ptb hosts, the versioned
        # webhook path and a Telegram bot API URL all
        # leaked whole beside the plain webhook forms.
        for text in (
                "hook https://canary.discord.com/api/webhooks/"
                "123456/abcdefghijklmnopqrstuvwxyz0123456789",
                "hook https://ptb.discord.com/api/v10/webhooks/"
                "123456/abcdefghijklmnopqrstuvwxyz0123456789",
                "hook https://discord.com/api/v10/webhooks/"
                "123456/abcdefghijklmnopqrstuvwxyz0123456789",
                "bot https://api.telegram.org/bot123456789:"
                "AAEabcdefghijklmnopqrstuvwxyz1234567/sendMessage"):
            self.assertNotIn(text.split()[-1], redact(text), text)
        text = "channel https://discord.com/channels/123/456"
        self.assertEqual(redact(text), text)

    def test_http_and_protocol_relative_webhooks_redact(self):
        # Only the https spelling was read: an http:// or
        # protocol-relative Discord/Slack/Telegram/Teams
        # webhook leaked whole beside its https twin.
        for text in (
                "hook http://discord.com/api/webhooks/"
                "123456/abcdefghijklmnopqrstuvwxyz0123456789",
                "hook //canary.discord.com/api/v10/webhooks/"
                "123456/abcdefghijklmnopqrstuvwxyz0123456789",
                "hook http://hooks.slack.com/services/T123/"
                "B123/abcdefghijklmnopqrstuvwxyz",
                "bot http://api.telegram.org/bot123456789:"
                "AAEabcdefghijklmnopqrstuvwxyz1234567/sendMessage",
                "hook http://outlook.office.com/webhook/"
                "abcdefghijklmnopqrstuvwxyz0123456789",
                "hook //example.webhook.office.com/"
                "abcdefghijklmnopqrstuvwxyz0123456789"):
            self.assertNotIn(text.split()[-1], redact(text), text)
        text = "channel http://discord.com/channels/123/456"
        self.assertEqual(redact(text), text)

    def test_webhook_host_spellings_redact(self):
        # Case, a trailing-dot host, an explicit port, a
        # bare host, userinfo, the office365/slack-gov
        # hosts and the http Zapier/Make/IFTTT forms are
        # the same posting credential as the https twin.
        for text in (
                "hook HTTPS://DISCORD.COM/API/WEBHOOKS/"
                "123456/abcdefghijklmnopqrstuvwxyz0123456789",
                "hook https://hooks.slack.com./services/T123/"
                "B123/abcdefghijklmnopqrstuvwxyz",
                "hook https://discord.com:443/api/webhooks/"
                "123456/abcdefghijklmnopqrstuvwxyz0123456789",
                "hook discord.com/api/webhooks/123456/"
                "abcdefghijklmnopqrstuvwxyz0123456789",
                "hook hooks.slack.com/services/T123/B123/"
                "abcdefghijklmnopqrstuvwxyz",
                "hook https://user:pass@hooks.slack.com/"
                "services/T123/B123/abcdefghijklmnopqrstuvwxyz",
                "hook https://outlook.office365.com/webhook/"
                "abcdefghijklmnopqrstuvwxyz0123456789",
                "hook https://tenant.webhook.office365.com/"
                "webhookb2/abcdefghijklmnopqrstuvwxyz0123456789",
                "hook https://hooks.slack-gov.com/services/"
                "T123/B123/abcdefghijklmnopqrstuvwxyz",
                "hook http://hooks.zapier.com/hooks/catch/"
                "123456/abcdefghijklmnopqrstuvwxyz",
                "hook //maker.ifttt.com/trigger/x/with/key/"
                "abcdefghijklmnopqrstuvwxyz",
                "hook hook.eu1.make.com/"
                "abcdefghijklmnopqrstuvwxyz0123456789"):
            self.assertNotIn("abcdefghijklmnopqrstuvwxyz",
                             redact(text), text)
        text = "channel https://discord.com/channels/123/456"
        self.assertEqual(redact(text), text)

    def test_labelled_values_in_other_positions_redact(self):
        # Escaped JSON, a two-argument setter, an XML
        # key/value pair, a meta content attribute and a
        # quoted curl user:password pair carry the label
        # and secret in separate places; every one leaked
        # whole (or its second word) beside key=value.
        for text in (
                r'{\"password\": \"hunter2secretvalue\"}',
                r"{\"api_key\": \"abc123secretvalue\"}",
                "[Environment]::SetEnvironmentVariable("
                "'PASSWORD','hunter2secretvalue')",
                "os.environ.setdefault('API_KEY',"
                "'abc123secretvalue')",
                "os.putenv('API_KEY','abc123secretvalue')",
                '<add key="Password" '
                'value="hunter2secretvalue" />',
                '<meta name="api-key" '
                'content="abc123secretvalue">',
                'curl -u "admin:hunter2 secretvalue" '
                "https://example.com"):
            cleaned = redact(text)
            self.assertNotIn("secretvalue", cleaned, text)
            self.assertNotIn("hunter2", cleaned, text)
        for text in (
                "os.getenv('API_KEY')",
                "SetEnvironmentVariable('PATH','/usr/bin')",
                '<add key="Theme" value="dark" />',
                '<meta name="description" content="A tool">'):
            self.assertEqual(redact(text), text)

    def test_trigger_inngest_and_friends_redact(self):
        # Trigger.dev/Inngest/Paddle/Apify/Kaggle/W&B/
        # Sonar/CircleCI/RubyGems/PubNub-secret/Matrix/
        # Figma/Jina/GitBook/Telnyx/Statsig tokens and an
        # Ansible Vault header leaked bare; the PubNub
        # publish/subscribe keys stay.
        for text in (
                "trigger tr_prod_abcdefghijklmnopqrstuvwxyz123456",
                "trigger tr_dev_abcdefghijklmnopqrstuvwxyz123456",
                "inngest signkey-prod-abcdefghijklmnopqrstuvwxyz",
                "paddle pdl_live_apikey_abcdefghijklmnopqrstuvwxyz1234",
                "paddle pdl_sdbx_apikey_abcdefghijklmnopqrstuvwxyz1234",
                "apify apify_api_abcdefghijklmnopqrstuvwxyz12345",
                "kaggle KGAT_abcdefghijklmnopqrstuvwxyz123456",
                "wandb wandb_v1_abcdefghijklmnopqrstuvwxyz1234567890",
                "sonar squ_0123456789abcdef0123456789abcdef01234567",
                "sonar sqa_0123456789abcdef0123456789abcdef01234567",
                "circle CCIPAT_abcdefghijklmnopqrstuvwxyz123456",
                "gems rubygems0123456789abcdef0123456789abcdef01234567",
                "pubnub sec-c-12345678-1234-1234-1234-123456789abc",
                "matrix syt_dXNlcg_abcdefghijklmnopqrstuvwxyz_123456",
                "figma figd_abcdefghijklmnopqrstuvwxyz1234567890",
                "jina jina_abcdefghijklmnopqrstuvwxyz123456",
                "gitbook gb_api_abcdefghijklmnopqrstuvwxyz123456",
                "telnyx KEY0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZab",
                "statsig secret-abcdefghijklmnopqrstuvwxyz123456",
                "vault $ANSIBLE_VAULT;1.1;AES256"):
            self.assertNotIn(text.split()[-1], redact(text), text)
        for text in ("pub-c-12345678-1234-1234-1234-123456789abc",
                     "sub-c-12345678-1234-1234-1234-123456789abc",
                     "secret-keeping is documented"):
            self.assertEqual(redact(text), text)

    def test_gateway_database_and_oauth_tokens_redact(self):
        # Vercel AI Gateway, a Neon password, Daytona,
        # Voyage, PayPal, Dropbox, legacy LangSmith,
        # Infisical, LaunchDarkly and Figma OAuth tokens
        # leaked bare; public keys and a Twilio SID stay.
        for text in (
                "vercel vck_abcdefghijklmnopqrstuvwxyz012345",
                "neon npg_abcdefghijklmnopqrstuvwxyz012345",
                "daytona dtn_abcdefghijklmnopqrstuvwxyz012345",
                "voyage pa-abcdefghijklmnopqrstuvwxyz0123456789",
                "paypal A21AAabcdefghijklmnopqrstuvwxyz0123456789abcd",
                "dropbox sl.Babcdefghijklmnopqrstuvwxyz0123456789abcdefghij",
                "langsmith ls__abcdefghijklmnopqrstuvwxyz012345",
                "infisical st.abcdefghijklmnopqrstuvwxyz."
                "abcdefghijklmnopqrstuvwxyz012345",
                "launchdarkly api-12345678-1234-1234-1234-"
                "1234567890ab",
                "figma figu_abcdefghijklmnopqrstuvwxyz012345"):
            self.assertNotIn(text.split()[-1], redact(text), text)
        for text in ("pk-lf-abcdefghijklmnopqrstuvwxyz012345",
                     "phc_abcdefghijklmnopqrstuvwxyz0123456789",
                     "AC" + "0" * 32):
            self.assertEqual(redact(text), text)

class TestSamlSentenceAndAccountToolForms(unittest.TestCase):
    def test_saml_colon_sentence_and_two_factor_forms_redact(self):
        # A bare SAMLResponse= field, "my password is: X"
        # (colon after "is") and the spelled two-factor
        # code forms leaked beside their covered twins.
        for text, secret in (
                ("SAMLResponse=PHNhbWxwOlJlc3BvbnNlPg==",
                 "PHNhbWxwOlJlc3BvbnNlPg=="),
                ("my password is: hunter2pass", "hunter2pass"),
                ("the secret is: abcdef123456", "abcdef123456"),
                ("two-factor code 123456", "123456"),
                ("2-factor code: 123456", "123456"),
                ("two factor authentication code 123456",
                 "123456")):
            self.assertNotIn(secret, redact(text), text)
        self.assertEqual(
            redact("two-factor authentication is enabled"),
            "two-factor authentication is enabled")

    def test_account_tool_positional_passwords_redact(self):
        # net user / useradd positional passwords leaked
        # beside htpasswd's; a flag, the "*" prompt and
        # prose after "net user" stay readable.
        for text, secret in (
                ("net user admin Hunter2Pass /add",
                 "Hunter2Pass"),
                ("useradd -p '$6$salt$hashvalue' admin",
                 "hashvalue"),
                ("usermod -p hashedvalue admin",
                 "hashedvalue")):
            self.assertNotIn(secret, redact(text), text)
        for text in ("net user admin /add",
                     "net user admin *",
                     "net user accounts are listed"):
            self.assertEqual(redact(text), text)


class TestCliFlagAndBareCodeForms(unittest.TestCase):
    def test_short_flag_passwords_redact(self):
        # ssh-keygen -P (old passphrase, both flags on one
        # line), rar/unrar -p, openssl enc -k, keytool
        # -storepass/-keypass space forms and az login -p
        # leaked beside zip -P and 7z -pvalue.
        for text, secret in (
                ("ssh-keygen -t ed25519 -P Hunter2Pass -f key",
                 "Hunter2Pass"),
                ("rar a -pHunter2Pass archive.rar secret.txt",
                 "Hunter2Pass"),
                ("unrar x -p Hunter2Pass archive.rar",
                 "Hunter2Pass"),
                ("openssl enc -aes-256-cbc -k Hunter2Pass "
                 "-in a -out b", "Hunter2Pass"),
                ("az login -u admin@example.com "
                 "-p Hunter2Pass", "Hunter2Pass")):
            self.assertNotIn(secret, redact(text), text)
        out = redact(
            "ssh-keygen -p -P OldPass123 -N NewPass456 -f key")
        self.assertNotIn("OldPass123", out)
        self.assertNotIn("NewPass456", out)
        out = redact(
            "keytool -genkey -storepass Hunter2Pass "
            "-keypass OtherPass456")
        self.assertNotIn("Hunter2Pass", out)
        self.assertNotIn("OtherPass456", out)

    def test_bare_code_wifi_auth_and_ni_sentence_redact(self):
        # _auth= (npmrc), a WIFI: QR P: field, sign-in /
        # confirmation codes, a bare code:/2fa:/totp and
        # "my NI number is ..." leaked beside their
        # covered twins; status/error codes stay prose.
        for text, secret in (
                ("_auth=YWRtaW46SHVudGVyMlBhc3M=",
                 "YWRtaW46SHVudGVyMlBhc3M="),
                ("WIFI:T:WPA;S:HomeNet;P:Hunter2Pass;;",
                 "Hunter2Pass"),
                ("sign-in code 123456", "123456"),
                ("confirmation code 123456", "123456"),
                ("code: 123456", "123456"),
                ("2fa: 123456", "123456"),
                ("totp 123456", "123456"),
                ("my NI number is AB123456C", "AB123456C"),
                ("national insurance number is "
                 "AB 12 34 56 C", "AB 12 34 56 C")):
            self.assertNotIn(secret, redact(text), text)
        for text in ("status code: 200",
                     "error code: 123456",
                     "exit code: 1", "author=tehj",
                     "the code review is done"):
            self.assertEqual(redact(text), text)

    def test_invisible_claims_and_commands_are_refused(self):
        # Invisible-only claims, unverified items and test
        # commands passed the strip check, redacted to blank
        # and were written as a receipt verify() rejected.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for kwargs in ({"claims": ["\u200b\u200b"]},
                           {"unverified": ["\ufeff"]},
                           {"tests": [{"command": "\u2060",
                                       "exit_code": 0}]}):
                with self.assertRaises(ValueError):
                    record(root, title="t", **kwargs)
            record(root, title="t", claims=["real claim"],
                   tests=[{"command": "pytest -q",
                           "exit_code": 0}])
            self.assertTrue(verify(root)[0])

    def test_non_string_head_anchor_fails_not_crashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record(root, title="t")
            for anchor in (123, b"x" * 64, ["a" * 64]):
                ok, problems = verify(root, expect_head=anchor)
                self.assertFalse(ok)
                self.assertTrue(any("expected head" in p
                                    for p in problems))

    def test_bare_scheme_credentials_redact(self):
        # A Basic value whose base64 holds no literal digit
        # leaked whole beside the digit-carrying spelling,
        # and bare Negotiate/NTLM tokens had no pattern at
        # all; the prose forms stay readable.
        for text, secret in (
                ("Basic dXNlcjpoaHVudGVyMg==",
                 "dXNlcjpoaHVudGVyMg"),
                ("Negotiate YIIabcdefghijklmnop",
                 "YIIabcdefghijklmnop"),
                ("NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAA"
                 "AAAAAAAAAAGAbEdAAAADw==", "TlRMTVNTUAAB")):
            self.assertNotIn(secret, redact(text), text)
        for text in ("Basic authentication is on",
                     "Basic Authentication header",
                     "Negotiate authentication terms first",
                     "NTLM authentication is enabled"):
            self.assertEqual(redact(text), text)

    def test_camelcase_key_and_pass_names_redact(self):
        # primaryKey=/adminPass= leaked beside their
        # snake_case twins, quoted, numeric, XML and
        # two-argument forms included; monkey/compass/
        # Keynote stay prose.
        for text, secret in (
                ("primaryKey=abc123def456", "abc123def456"),
                ('"primaryKey": "abc123def456"',
                 "abc123def456"),
                ("'adminPass': 'hunter2'", "hunter2"),
                ('{"instrumentationKey": 12345678}',
                 "12345678"),
                ("InstrumentationKey=12345678-1234-1234-"
                 "1234-123456789abc", "12345678-1234"),
                ("primarykey=abc123def456", "abc123def456"),
                ("adminpass=hunter2", "hunter2"),
                ("<primaryKey>abc123def456</primaryKey>",
                 "abc123def456"),
                ("os.environ.setdefault('primaryKey', "
                 "'abc123def456')", "abc123def456")):
            self.assertNotIn(secret, redact(text), text)
        for text in ("monkey=banana", "compass=north",
                     '{"monkey": "banana"}',
                     '"compass": "north"',
                     "Keynote=speaker", "keyboard=us",
                     "bypass=1"):
            self.assertEqual(redact(text), text)

    def test_mkpasswd_chpasswd_and_crypt_hashes_redact(self):
        for text, secret in (
                ("mkpasswd -m sha-512 hunter2", "hunter2"),
                ("echo 'admin:hunter2' | chpasswd",
                 "hunter2"),
                ("chpasswd <<< 'admin:hunter2'", "hunter2"),
                ("hash $6$saltstring$stuvwxyzABCDEFGHIJKL"
                 "MNOPQRSTUVWXYZ0123456789abcd",
                 "stuvwxyzABC"),
                ("hash $y$j9T$saltsaltsalt$stuvwxyzABCDE"
                 "FGHIJKLMNOPQRSTUVWXYZ0123",
                 "stuvwxyzABC")):
            self.assertNotIn(secret, redact(text), text)
        for text in ("admin:hunter2 was the login",
                     "meeting at 10:30 tomorrow",
                     "$6 is the price"):
            self.assertEqual(redact(text), text)


    def test_database_clients_sudo_and_passwordless_prose(self):
        for text, secret in (
                ("mysqldump -phunter2 db", "hunter2"),
                ("mysqladmin -phunter2 ping", "hunter2"),
                ("SSHPASS=hunter2 sshpass -e ssh host",
                 "hunter2"),
                ("redis-cli -a hunter2 ping", "hunter2"),
                ("redis-cli --pass hunter2 ping", "hunter2"),
                ("mongo -p hunter2", "hunter2"),
                ("mosquitto_pub -P hunter2 -t topic", "hunter2"),
                ("lftp -u user,hunter2 host", "hunter2"),
                ("rabbitmqctl add_user admin hunter2",
                 "hunter2"),
                ("etcdctl user add admin:hunter2", "hunter2"),
                ("echo hunter2 | sudo -S ls", "hunter2"),
                ("sudo -S <<< hunter2 ls", "hunter2")):
            self.assertNotIn(secret, redact(text), text)
        for text in (
                # "-p db" is a prompt plus a database name.
                "mysqldump -u root -p mydb",
                "echo hello | sudo ls",
                # The unquoted prose guard, in every quoted
                # and XML twin that lacked it.
                '{"passwordless": "true"}',
                '{"secretary": "Jo"}',
                '{"tokenism": "true"}',
                '{"passwordless": 1}',
                "<passwordless>true</passwordless>",
                'SetEnvironmentVariable("PASSWORDLESS", "true")',
                "--passwordless=true"):
            self.assertEqual(redact(text), text)


    def test_account_tools_stdin_and_misredacted_flags(self):
        # dscl/security/pulumi/yarn/composer/vault/ngrok/
        # smbclient/doctl/registry-login credentials leaked,
        # several beside a mis-redaction that ate the flag,
        # hostname or account name instead: "auth login"
        # read as Redis AUTH, "-password" inside
        # add-generic-password read as PowerShell, and the
        # boolean --with-token/--passwd-on-stdin flags ate
        # the next word while the stdin password stood.
        for text in (
                "yarn config set npmAuthToken hunter2secret",
                "echo hunter2secret | passwd --stdin bob",
                "printf '%s' hunter2secret | sudo -S ls",
                "printf hunter2secret | passwd --stdin bob",
                "dscl . -passwd /Users/bob hunter2secret",
                "dscl . -passwd /Users/bob oldpass1 newpass2",
                "security add-generic-password -a bob "
                "-s svc -w hunter2secret",
                "security add-internet-password -a bob "
                "-s example.com -w hunter2secret",
                "smbclient //server/share -U bob%hunter2secret",
                "smbclient //server/share "
                "--user=bob%hunter2secret",
                "doctl auth init -t hunter2secret",
                "doctl auth init --access-token hunter2secret",
                "pulumi config set --secret dbPassword "
                "hunter2secret",
                "pulumi config set dbPassword hunter2secret "
                "--secret",
                "echo hunter2secret | gh auth login "
                "--with-token",
                "echo hunter2secret | pass insert -e email/bob",
                "echo hunter2secret | openconnect "
                "--passwd-on-stdin vpn.example.com",
                "echo hunter2secret | docker login -u bob "
                "--password-stdin",
                "helm registry login registry.example.com "
                "-u bob -p hunter2secret",
                "skopeo login -u bob -p hunter2secret "
                "registry.example.com",
                "crane auth login registry.example.com "
                "-u bob -p hunter2secret",
                "oras login registry.example.com "
                "-u bob -p hunter2secret",
                "sonar-scanner -Dsonar.login=hunter2secret",
                "gem push gem.gem --key hunter2secret",
                "twine upload -p hunter2secret dist/*",
                "composer config --global "
                "github-oauth.github.com hunter2secret",
                "composer config http-basic.example.com bob "
                "hunter2secret",
                "vault login hunter2secret",
                "ncftp -u bob -p hunter2secret ftp.example.com",
                "tailscale up --authkey hunter2secret",
                "ngrok config add-authtoken hunter2secret",
                "ngrok authtoken hunter2secret",
                "knife client create bob hunter2secret"):
            self.assertNotIn("hunter2secret", redact(text), text)
            self.assertNotIn("oldpass1", redact(text), text)
            self.assertNotIn("newpass2", redact(text), text)
        for text in (
                "gh auth status",
                "crane auth login registry.example.com",
                "security find-generic-password -a bob "
                "-s svc -w",
                "pulumi config set region us-east-1",
                "echo hello | sudo ls",
                "echo hello | gh auth status",
                "dscl . -read /Users/bob",
                "yarn config set registry "
                "https://registry.example.com",
                "openconnect --passwd-on-stdin "
                "vpn.example.com",
                "twine upload --repository-url "
                "https://example.com dist/*",
                "gem push --host https://example.com gem.gem"):
            self.assertEqual(redact(text), text)
        # Redis AUTH itself still redacts.
        self.assertNotIn(
            "hunter2secret", redact("AUTH default hunter2secret"))
        self.assertNotIn(
            "hunter2secret", redact("redis-cli AUTH hunter2secret"))


class TestDeployAndDatabaseToolForms(unittest.TestCase):
    def test_positional_and_stdin_fed_secrets_redact(self):
        # vercel env add ate the environment name as the
        # label's value and left the secret standing; cargo
        # login / nuget / sqlcmd / isql / certutil / keytool
        # variants and here-string stdin feeds leaked whole.
        for text in (
                "vercel env add API_KEY production hunter2secret",
                "vercel env add API_KEY preview hunter2secret --yes",
                "vercel env add API_KEY production <<< hunter2secret",
                "cargo login hunter2secret",
                "cargo login --registry myreg hunter2secret",
                "nuget setapikey hunter2secret "
                "-source https://api.nuget.org",
                "nuget push pkg.nupkg hunter2secret "
                "-source https://api.nuget.org",
                "dotnet nuget push pkg.nupkg -k hunter2secret",
                "sqlcmd -S server -U alice -P hunter2secret",
                "bcp db.dbo.t out data.txt -S server -U alice "
                "-P hunter2secret -c",
                "isql -v DSN alice hunter2secret",
                "isql DSN alice hunter2secret -v",
                "certutil -f -p hunter2secret -importpfx cert.pfx",
                "keytool -importkeystore -srcstorepass "
                "hunter2secret -deststorepass hunter2secret",
                "pass insert email/alice hunter2secret",
                "gopass insert email/alice hunter2secret",
                "wrangler secret put API_KEY <<< hunter2secret",
                "echo hunter2secret | wrangler secret put API_KEY",
                "firebase functions:secrets:set API_KEY "
                "<<< hunter2secret",
                "echo hunter2secret | fly secrets import",
                "podman login --password-stdin "
                "registry.example.com <<< hunter2secret",
                "pass insert -e email/alice <<< hunter2secret",
                "gh auth login --with-token <<< hunter2secret"):
            self.assertNotIn("hunter2secret", redact(text), text)
        # The environment name is not the secret.
        self.assertIn(
            "production",
            redact("vercel env add API_KEY production "
                   "hunter2secret"))
        for text in (
                "cargo build --release",
                "vercel env ls production",
                "nuget push pkg.nupkg "
                "-source https://api.nuget.org",
                "isql -v DSN alice",
                "pass insert email/alice",
                "pass generate email/alice 20",
                "minisign -G -p pub -s sec -W",
                "signify -G -p pub -s sec",
                "sqlcmd -S server -E -Q 'select 1'",
                "certutil -hashfile file.zip SHA256",
                "echo hello | wrangler deploy"):
            self.assertEqual(redact(text), text)

    def test_poetry_rclone_ldap_snmp_and_stdin_secrets(self):
        # Poetry's config setters, choco apikey, rclone
        # obscure/config pairs, smbpasswd, a dotted firebase
        # config key, az keyvault --value, mqtt -P, LDAP -w,
        # SNMP -A/-X/-c (two flag secrets in one command),
        # ipmitool -P and gcloud/az stdin feeds leaked whole
        # beside their covered twins.
        for text in (
                "poetry config pypi-token.pypi hunter2secret",
                "poetry config http-basic.pypi alice "
                "hunter2secret",
                "choco apikey --source https://choco.example.com "
                "--key hunter2secret",
                "rclone config create remote s3 "
                "access_key_id AKIAEXAMPLE "
                "secret_access_key hunter2secret",
                "rclone obscure hunter2secret",
                "firebase functions:config:set "
                "api.key=hunter2secret other.id=123",
                "az keyvault secret set --vault-name v "
                "--name app --value hunter2secret",
                "az keyvault secret set --vault-name v "
                "--name app --value=hunter2secret",
                "echo hunter2secret | gcloud secrets versions "
                "add mysecret --data-file=-",
                "gcloud secrets versions add mysecret "
                "--data-file=- <<< hunter2secret",
                "printf %s hunter2secret | az keyvault secret "
                "set --vault-name v --name app --value @-",
                "mqtt pub -t topic -m hello -u alice "
                "-P hunter2secret",
                "ldapsearch -x -D cn=admin -w hunter2secret",
                "ldappasswd -x -D cn=admin -w bindpass "
                "-s hunter2secret cn=alice",
                "snmpwalk -v3 -u alice -A hunter2secret "
                "-a SHA -X hunter2secret -x AES host",
                "snmpwalk -v2c -c hunter2secret host",
                "ipmitool -H host -U admin -P hunter2secret "
                "chassis status",
                "smbpasswd -s alice hunter2secret",
                "smbpasswd alice hunter2secret"):
            self.assertNotIn("hunter2secret", redact(text), text)
            self.assertNotIn("bindpass", redact(text), text)
        for text in (
                "poetry config virtualenvs.in-project true",
                "rclone config create remote drive",
                "rclone config show",
                "choco install git",
                "az keyvault secret show --vault-name v "
                "--name app",
                "firebase functions:config:get",
                "firebase functions:config:set other.id=123",
                "gcloud secrets versions list mysecret",
                "mqtt pub -t topic -m hello -p 1883",
                "ldapsearch -x -W -D cn=admin",
                "ldapsearch -x -b dc=example,dc=com",
                "ipmitool -H host -p 623 -U admin chassis status",
                "smbpasswd -a alice",
                "echo hello | gcloud secrets versions list "
                "mysecret"):
            self.assertEqual(redact(text), text)

    def test_flag_shadowed_and_account_tool_secrets(self):
        # A boolean flag ate the following --password flag
        # as its value; rabbitmqctl change_password,
        # mosquitto --pw, bw/cf/swift/mc/hatch/p4/tfvc,
        # Oracle user/pass@db, db2 USING, nodetool -pw,
        # cypher-shell -p, vault unseal, cloudflared
        # service install, bundle config credentials and
        # docker-secret/az-devops stdin feeds leaked whole.
        for text in (
                "tool --token-auth --password hunter2secret",
                "argocd account update-password "
                "--current-password hunter2secret "
                "--new-password newpass99",
                "rabbitmqctl change_password alice "
                "hunter2secret",
                "mosquitto_sub --pw hunter2secret -t topic",
                "mosquitto_passwd -b passwd alice "
                "hunter2secret",
                "bw login alice@example.com hunter2secret",
                "bw unlock hunter2secret",
                "cf login -u admin -p hunter2secret",
                "swift -A https://auth -U admin "
                "-K hunter2secret list",
                "mc alias set minio https://minio.example.com "
                "admin hunter2secret",
                "hatch publish -a hunter2secret",
                "p4 login -p hunter2secret",
                "p4 -P hunter2secret sync",
                "tfvc get /login:admin,hunter2secret",
                "sqlplus admin/hunter2secret@PRODDB",
                "expdp admin/hunter2secret@PRODDB "
                "directory=DATA_PUMP_DIR",
                "db2 connect to PROD user admin "
                "using hunter2secret",
                "nodetool -u admin -pw hunter2secret status",
                "cypher-shell -u neo4j -p hunter2secret",
                "vault operator unseal hunter2secret",
                "cloudflared service install hunter2secret",
                "netbird up --setup-key hunter2secret",
                "flatpak remote-add "
                "--authenticator-arg=hunter2secret flathub "
                "https://flathub.org/repo",
                "npm publish --otp hunter2secret",
                "bundle config set --global "
                "rubygems.pkg.github.com admin:hunter2secret",
                "bundle config set rubygems.pkg.github.com "
                "hunter2secret",
                "echo hunter2secret | docker secret create "
                "db_password -",
                "echo hunter2secret | az devops login",
                "az devops login <<< hunter2secret",
                'System.setProperty("api.key", '
                '"hunter2secret")',
                "call (020) 7946 0958 tomorrow",
                "call +44 20 7946 0958 tomorrow",
                "phone: +1 (415) 555-0132"):
            self.assertNotIn("hunter2secret", redact(text), text)
            self.assertNotIn("7946 0958", redact(text), text)
            self.assertNotIn("555-0132", redact(text), text)
        for text in (
                "tool --password --help",
                "bundle config set path vendor/bundle",
                "bundle config set mirror.https://rubygems.org "
                "https://mirror.example.com",
                "bw login --apikey",
                "vault operator unseal -reset",
                "echo hello | docker secret list",
                "order 1234 5678 shipped",
                "version 1.20 7946 0958 notes"):
            self.assertEqual(redact(text), text)


class TestWindowsSqlAndLedgerForms(unittest.TestCase):
    def test_positional_and_stdin_secrets_redact(self):
        for text in (
                r"net use \\server\share /user:admin hunter2secret",
                "schtasks /create /tn job /ru admin "
                "/rp hunter2secret /tr calc",
                r"psexec \\host -u admin -p hunter2secret cmd",
                "winrs -r:host -u:admin -p:hunter2secret cmd",
                "7z a -p hunter2secret archive.7z file.txt",
                "pdftk in.pdf output out.pdf user_pw hunter2secret "
                "owner_pw hunter2secret",
                "db.example.com:5432:app:admin:hunter2secret",
                "codecov -t hunter2secret",
                "CREATE USER 'admin'@'%' IDENTIFIED BY "
                "'hunter2secret';",
                'db.auth("admin", "hunter2secret")',
                "CONFIG SET requirepass hunter2secret",
                "userPassword:: aHVudGVyMnNlY3JldA==",
                "kadmin.local -q 'addprinc -pw hunter2secret admin'",
                "echo -e 'hunter2secret\\nhunter2secret' "
                "| passwd admin",
                "printf 'hunter2secret' | gpg --batch "
                "--passphrase-fd 0 -c file",
                'new NetworkCredential("admin", "hunter2secret")',
                'DriverManager.getConnection(url, "admin", '
                '"hunter2secret")',
                'user = "admin:hunter2secret"',
                "ck_" + "a1b2c3d4" * 5,
                "sk.eyJ1IjoiYSIsImEiOiJjbCJ9."
                "abcdefghijklmnopqrstuv",
                "admin:$apr1$hfT7jp2q$AbCdEfGhIjKlMnOpQrStUv:"
                "1000:1000::/home/admin:/bin/bash",
                "dockerconfigjson: hunter2secret",
                "tls.key: hunter2secret",
                "id_rsa: hunter2secret"):
            self.assertNotIn("hunter2secret", redact(text), text)
            self.assertNotIn("aHVudGVyMnNlY3JldA==",
                             redact(text), text)
        for text in (
                "echo hello | passwd --help",
                "gpg --passphrase-fd 0 -c file",
                "pk.eyJ1IjoiYSIsImEiOiJjbCJ9."
                "abcdefghijklmnopqrstuv",
                "tls.crt: public-cert",
                "client-certificate-data: public-cert"):
            self.assertEqual(redact(text), text)

    def test_key_blocks_redact(self):
        text = ("-----BEGIN OpenVPN Static key V1-----\n"
                "hunter2secret\n"
                "-----END OpenVPN Static key V1-----")
        self.assertNotIn("hunter2secret", redact(text))
        text = ("Public-Lines: 6\nAAAAB3NzaC1yc2E=\n"
                "Private-Lines: 14\nhunter2secretmaterial\n"
                "Private-MAC: abc123def")
        out = redact(text)
        self.assertNotIn("hunter2secretmaterial", out)
        self.assertNotIn("abc123def", out)
        self.assertIn("AAAAB3NzaC1yc2E=", out)

    def test_long_token_redacts_without_quadratic_scan(self):
        # A 20,000-character token took minutes when the
        # compound-key patterns retried at every offset.
        text = "x" * 20000 + " password=hunter2secret"
        self.assertNotIn("hunter2secret", redact(text))

    def test_ledger_path_and_timestamp_spoofs_fail(self):
        import os
        from agent_receipts.core import canonical
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                record(root / "missing", title="t")
            (root / "afile").write_text("x")
            with self.assertRaises(ValueError):
                record(root / "afile", title="t")
            ledger = root / ".agent-receipts"
            ledger.mkdir()
            os.symlink("receipts.jsonl",
                       ledger / "receipts.jsonl")
            with self.assertRaises(ValueError):
                record(root, title="t")
            ok, _ = verify(root)
            self.assertFalse(ok)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record(root, title="one")
            record(root, title="two")
            receipts = read_receipts(root)
            receipts[1]["timestamp"] = \
                "2000-01-01T00:00:00+00:00"
            receipts[1]["hash"] = receipt_hash(receipts[1])
            ledger_path(root).write_text(
                "".join(canonical(r) + "\n" for r in receipts))
            ok, problems = verify(root)
            self.assertFalse(ok)
            self.assertTrue(any("backwards" in p
                                for p in problems))
            receipts[1]["timestamp"] = \
                "2999-01-01T00:00:00+00:00"
            receipts[1]["hash"] = receipt_hash(receipts[1])
            ledger_path(root).write_text(
                "".join(canonical(r) + "\n" for r in receipts))
            ok, problems = verify(root)
            self.assertFalse(ok)
            self.assertTrue(any("future" in p
                                for p in problems))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record(root, title="one")
            receipts = read_receipts(root)
            receipts[0]["git"]["changed_files"] = \
                ["/home/someone/.ssh/id_rsa"]
            receipts[0]["hash"] = receipt_hash(receipts[0])
            ledger_path(root).write_text(
                canonical(receipts[0]) + "\n")
            ok, _ = verify(root)
            self.assertFalse(ok)


class TestOversizeAndBackslashShapes(unittest.TestCase):
    def _tampered_ok(self, mutate):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record(root, title="First")
            receipts = read_receipts(root)
            mutate(receipts[0])
            receipts[0]["hash"] = receipt_hash(receipts[0])
            ledger_path(root).write_text(
                json.dumps(receipts[0]) + "\n")
            ok, _ = verify(root)
            return ok

    def test_backslash_escapes_fail_verification(self):
        # The forward-slash escape was refused; the Windows
        # spellings of the same path verified clean.
        for changed in (["..\\..\\etc\\passwd"],
                        ["\\\\server\\share\\x"],
                        ["C:secret.txt"],
                        ["b.py", "a.py"]):
            self.assertFalse(self._tampered_ok(
                lambda r, c=changed:
                r["git"].__setitem__("changed_files", c)),
                changed)
        # A backslash inside a plain filename is git's to
        # report and still verifies.
        self.assertTrue(self._tampered_ok(
            lambda r: r["git"].__setitem__(
                "changed_files", ["a\\b.py"])))

    def test_oversize_fields_fail_verification(self):
        # Verify re-redacts every field; a 5MB title hung
        # it for over a minute.
        self.assertFalse(self._tampered_ok(
            lambda r: r.__setitem__("title", "A" * 5000)))
        self.assertFalse(self._tampered_ok(
            lambda r: r.__setitem__("claims", ["c"] * 51)))
        self.assertFalse(self._tampered_ok(
            lambda r: r.__setitem__("tests", [
                {"command": "x", "exit_code": 10 ** 30}])))
        self.assertTrue(self._tampered_ok(
            lambda r: r.__setitem__("tests", [
                {"command": "x", "exit_code": -9}])))

    def test_record_refuses_oversize_before_redacting(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                record(Path(tmp), title="A" * 5000)
            with self.assertRaises(ValueError):
                record(Path(tmp), title="ok",
                       claims=["c"] * 51)

    def test_secret_named_files_redact_to_one_entry(self):
        # Two files named after their secrets redacted to
        # the same changed_files entry and record() wrote
        # a receipt its own verify() rejected.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=root)
            subprocess.run(["git", "config", "user.email",
                            "a@b.c"], cwd=root)
            subprocess.run(["git", "config", "user.name",
                            "A"], cwd=root)
            (root / "a.txt").write_text("x")
            subprocess.run(["git", "add", "."], cwd=root)
            subprocess.run(["git", "commit", "-qm", "init"],
                           cwd=root)
            (root / "password=hunter2one.txt").write_text("x")
            (root / "password=hunter2two.txt").write_text("x")
            receipt = record(root, title="First")
            self.assertEqual(
                receipt["git"]["changed_files"],
                ["password=[redacted]"])
            ok, problems = verify(root)
            self.assertTrue(ok, problems)



class TestKeyLabelSpaceForms(unittest.TestCase):
    def test_key_and_pass_labels_redact(self):
        # The key=value twins redacted; the space-separated
        # note form leaked whole.
        for text, secret in (
                ("recovery key ABCD-EFGH-IJKL-MNOP", "ABCD-EFGH"),
                ("backup key ABCD-EFGH-IJKL-MNOP", "ABCD-EFGH"),
                ("master key ABCD-EFGH-IJKL-MNOP", "ABCD-EFGH"),
                ("decryption key hunter2secret", "hunter2secret"),
                ("signing key hunter2secret", "hunter2secret"),
                ("recovery_key=hunter2secret", "hunter2secret"),
                ("backup_key=hunter2secret", "hunter2secret"),
                ("db pass hunter2secret", "hunter2secret"),
                ("admin pass hunter2secret", "hunter2secret"),
                ("cred=hunter2secret", "hunter2secret"),
                ("credentials hunter2secret", "hunter2secret"),
                ("login credentials admin hunter2secret",
                 "hunter2secret"),
                ("security answer FluffyTheCat", "FluffyTheCat"),
                ("mother maiden name Smithsonian", "Smithsonian"),
                ("answer to security question FluffyTheCat",
                 "FluffyTheCat"),
                ("kerberos ticket abcdef1234567890token",
                 "abcdef1234567890")):
            self.assertNotIn(secret, redact(text), text)

    def test_key_label_prose_stays(self):
        for text in ("master key insight for the design",
                     "recovery key rotation is scheduled",
                     "credentials handling guidance",
                     "security answer handling notes",
                     "signing key rotation"):
            self.assertEqual(redact(text), text, text)


class TestFoldedCredentialHeaders(unittest.TestCase):
    def test_scheme_and_token_split_over_lines_redact(self):
        # The header pattern ate the scheme word on the
        # first line and left the token under it.
        for text, secret in (
                ("Authorization: Bearer\nabcdef1234567890token",
                 "abcdef1234567890"),
                ("Authorization: Basic\ndXNlcjpoaW50ZXIy",
                 "dXNlcjpoaW50ZXIy"),
                ("Authorization: Bearer abcdef1234\n 567890token",
                 "567890token"),
                ("X-Api-Key: abcdef1234\n 567890token",
                 "567890token"),
                ("Cookie: session=abcdef1234\n 567890",
                 "567890")):
            self.assertNotIn(secret, redact(text), text)


class TestSpacedAndLeetLabels(unittest.TestCase):
    def test_spelled_out_and_leet_labels_redact(self):
        for text in ("p a s s w o r d = hunter2secret",
                     "p.a.s.s.w.o.r.d: hunter2secret",
                     "t o k e n abcdef1234567890",
                     "s e c r e t hunter2secret",
                     "p@ssword=hunter2secret",
                     "passw0rd: hunter2secret",
                     "p@55w0rd=hunter2secret",
                     "t0ken=abcdef1234567890"):
            self.assertNotIn("hunter2secret", redact(text), text)
            self.assertNotIn("abcdef1234567890", redact(text),
                             text)

    def test_leet_prose_stays_readable(self):
        self.assertIn("reset", redact("p@ssword reset flow"))


class TestBlankActor(unittest.TestCase):
    def test_blank_actor_refused_and_fails_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                record(Path(tmp), title="First", actor="")
            root = Path(tmp)
            record(root, title="First")
            receipts = read_receipts(root)
            receipts[0]["actor"] = "  "
            receipts[0]["hash"] = receipt_hash(receipts[0])
            ledger_path(root).write_text(
                json.dumps(receipts[0]) + "\n")
            ok, _ = verify(root)
            self.assertFalse(ok)

class TestSplitPassLabels(unittest.TestCase):
    def test_split_and_emphasised_labels_redact(self):
        # pass_word=/pass-word:/pass word = and the
        # markdown-emphasised label leaked whole beside
        # the plain password= form.
        secret = "Sup3rSecret99"
        for text in (
                "pass_word=" + secret,
                "pass-word: " + secret,
                "pass word = " + secret,
                "pass_phrase=" + secret,
                "pass_code: " + secret,
                '"pass_word": "' + secret + '"',
                "<pass_word>" + secret + "</pass_word>",
                "--pass-word " + secret,
                "**password**: " + secret,
                "*api key*: " + secret):
            self.assertNotIn(secret, redact(text), text)
        self.assertEqual(redact("pass the word around"),
                         "pass the word around")


class TestArrowAndEmphasisedSpaceSecrets(unittest.TestCase):
    def test_arrow_emphasised_space_and_login_slash_redact(self):
        # "password -> hunter2", "**Password** hunter2" and
        # "login: admin/hunter2" leaked whole beside their
        # password= / plain-space / login-credentials twins.
        secret = "hunter2secret"
        for text in (
                "password -> " + secret,
                "api_key -> " + secret,
                "secret key -> " + secret,
                "password \u2192 " + secret,
                "auth -> Bearer " + secret,
                "**Password** " + secret,
                "*api key* " + secret,
                "`token` " + secret,
                "login: admin/" + secret,
                "login: admin / " + secret):
            self.assertNotIn(secret, redact(text), text)
        for prose in ("passwordless -> true",
                      "secretary -> tehj",
                      "**password** reset flow",
                      "`token` expiry is soon",
                      "login: admin / dashboard"):
            self.assertEqual(redact(prose), prose, prose)


class TestSeparatorAndLinkLabelSecrets(unittest.TestCase):
    def test_separator_link_and_set_to_forms_redact(self):
        # Dash/semicolon/pipe/comma/slash separators, a
        # markdown link label, strikethrough/highlight
        # labels, "set to" sentences and a bare pw label
        # all leaked whole beside their colon/space twins.
        secret = "hunter2secret"
        for text in (
                "password - " + secret,
                "password; " + secret,
                "password, " + secret,
                "password | " + secret,
                "api key - " + secret,
                "secret/" + secret,
                "~~password~~: " + secret,
                "~~password~~ " + secret,
                "==password== " + secret,
                "[password](" + secret + ")",
                "[api key](" + secret + ")",
                "[token][" + secret + "]",
                "password set to " + secret,
                "api key set to " + secret,
                "token changed to " + secret,
                "credentials - admin " + secret,
                "login - admin/" + secret,
                "pw: " + secret,
                "pw " + secret):
            self.assertNotIn(secret, redact(text), text)
        for prose in ("password - reset flow",
                      "secret; santa gift",
                      "api key - rotation guide",
                      "[password](https://example.com/reset)",
                      "[password](#reset)",
                      "[password](docs/password.md)",
                      "credentials - handling guide",
                      "login - admin / dashboard",
                      "password/token rotation"):
            self.assertEqual(redact(prose), prose, prose)


class TestComparisonVerbAndCredsSecrets(unittest.TestCase):
    def test_comparison_emphasis_and_tag_forms_redact(self):
        # A comparison operator, a colon inside underscore
        # emphasis, an ellipsis separator and an unclosed
        # XML tag all leaked whole beside their assignment
        # twins; "password ==" even redacted the second
        # equals as the value and left the secret standing.
        secret = "hunter2secret"
        for text in (
                "password == " + secret,
                "password = = " + secret,
                "password === " + secret,
                "password != " + secret,
                "api_key == " + secret,
                "token == " + secret,
                "_password:_ " + secret,
                "__password:__ " + secret,
                "_api key:_ " + secret,
                "password..." + secret,
                "password... " + secret,
                "password\u2026 " + secret,
                "<password>" + secret,
                "<api-key>" + secret):
            self.assertNotIn(secret, redact(text), text)
        for prose in ("token == expired",
                      "password >= 8 characters",
                      "password... the story continues",
                      "<password>field is required"):
            self.assertEqual(redact(prose), prose, prose)

    def test_verb_creds_and_hint_forms_redact(self):
        # Other tenses of the "password is ..." sentence,
        # the short creds label, slash/colon pairs and a
        # hint carrying the password leaked whole beside
        # their covered twins.
        secret = "hunter2secret"
        for text in (
                "password will be " + secret,
                "password remains " + secret,
                "password equals " + secret,
                "password should be " + secret,
                "api key will be " + secret,
                "token remains " + secret,
                "creds: admin:" + secret,
                "creds: admin / " + secret,
                "creds admin/" + secret,
                "credentials are admin / " + secret,
                "login is admin / " + secret,
                "password hint: " + secret,
                "password hint is " + secret):
            self.assertNotIn(secret, redact(text), text)
        for prose in ("the password will be reset tomorrow",
                      "password remains unchanged for now",
                      "password equals the username is rejected",
                      "token remains valid for an hour",
                      "api key will be rotated next week",
                      "credentials are handled by the vault",
                      "creds: see the wiki page",
                      "creds admin/dashboard",
                      "password hint: your first pet"):
            self.assertEqual(redact(prose), prose, prose)


class TestRound72Redaction(unittest.TestCase):
    def test_reversed_bare_and_zero_width_secrets(self):
        # The value-first sentence, the spaced session
        # id, no-space semicolon/pipe separators, the
        # parenthesised verb, bare Authorization/creds/
        # login/pass labels and a zero-width separator
        # all leaked whole beside their covered twins.
        secret = "hunter2secret"
        for text in (secret + " is the password",
                     secret + " was the password",
                     "`" + secret + "` is the password",
                     "session id: " + secret,
                     "password;" + secret,
                     "password|" + secret,
                     "password (is) " + secret,
                     "Authorization " + secret,
                     "creds " + secret,
                     "login " + secret,
                     "pass " + secret,
                     "password\u200b" + secret,
                     "password\ufeff" + secret):
            self.assertNotIn(secret, redact(text), text)
        for prose in ("security is the password policy",
                      "login registry.example.com",
                      "pass the word around",
                      "creds are handled by the vault",
                      "authorization is required",
                      "session id is required",
                      "password; the story continues"):
            self.assertEqual(redact(prose), prose, prose)

class TestRound73Redaction(unittest.TestCase):
    def test_possessive_dash_and_bare_session_secrets(self):
        # The possessive/key-label reversed sentence,
        # em/en-dash, parenthesised and dot-colon
        # separators, bare session/cookie/jwt labels,
        # the "was" verb and joiner separators all
        # leaked whole beside their covered twins.
        secret = "hunter2secret"
        for text in (secret + " is my password",
                     secret + " is your password",
                     secret + " is the api key",
                     secret + "value is the access key",
                     secret + " is a password",
                     "password \u2014 " + secret,
                     "password \u2013 " + secret,
                     "password(" + secret + ")",
                     "password.: " + secret,
                     "session abc123secretvalue",
                     "cookie abc123secretvalue",
                     "jwt abc123secretvalue",
                     "token was " + secret + "value",
                     "secret was " + secret + "value",
                     "api key was " + secret + "value",
                     "password\u200c" + secret,
                     "password\u200d" + secret,
                     "session\u200babc123secretvalue"):
            self.assertNotIn("hunter2secret", redact(text),
                             text)
            self.assertNotIn("abc123secret", redact(text),
                             text)
        for prose in ("security is my password policy",
                      "session expired",
                      "cookie policy applies",
                      "jwt expiry is soon",
                      "token was expired",
                      "password (reset) flow"):
            self.assertEqual(redact(prose), prose, prose)


class TestRound74Redaction(unittest.TestCase):
    def test_comma_bullet_and_parenthetical_secrets(self):
        # The comma, minus-sign, bullet and middot
        # separators, the parenthetical reversed form
        # and the spaced fullwidth separator all leaked
        # whole beside their covered twins.
        secret = "hunter2secret"
        for text in ("password," + secret,
                     "password, " + secret,
                     "token," + secret,
                     "password \u2212 " + secret,
                     "password\u2212" + secret,
                     "token \u2022 " + secret,
                     "secret \u00b7 " + secret,
                     secret + " (my password)",
                     secret + " (the api key)",
                     "password \uff1a " + secret,
                     "password \uff1d " + secret):
            self.assertNotIn(secret, redact(text), text)
        for prose in (
                "password, token rotation and secret sharing",
                "security (my password policy)",
                "password policy, token expiry",
                "the token \u2022 rotation schedule",
                "secret \u00b7 santa list"):
            self.assertEqual(redact(prose), prose, prose)


class TestRound75Redaction(unittest.TestCase):
    def test_bracket_label_and_exotic_separator_secrets(self):
        # A bracketed label heading, the exotic spaced
        # separators and the percent-encoded space leaked
        # whole beside their plain twins.
        secret = "hunter2secret"
        for text in ("[password] " + secret,
                     "(password) " + secret,
                     "{token} " + secret + "value",
                     "[api key] " + secret + "value",
                     "password ~ " + secret,
                     "password # " + secret,
                     "password * " + secret,
                     "password + " + secret,
                     "password & " + secret,
                     "password % " + secret,
                     "password ! " + secret,
                     "password ? " + secret,
                     "password ^ " + secret,
                     "password%20" + secret,
                     "password+" + secret):
            self.assertNotIn(secret, redact(text), text)
        for prose in ("(password) reset flow",
                      "password & token rotation",
                      "secret * santa list",
                      "password ~ reset instructions",
                      "[password] field is required",
                      "token # rotation"):
            self.assertEqual(redact(prose), prose, prose)

    def test_adversarial_summaries_redact_in_linear_time(self):
        # A 20,000-character summary (the cap) of "=",
        # "a=", brackets or label soup took 10-20 seconds
        # to redact: the reversed-sentence lookaheads
        # retried at every offset inside one token, the
        # emphasis fold rescanned at every "_" and the
        # webhook userinfo rescanned for an "@" that
        # never came. verify() on an untrusted ledger
        # could hang CI on one crafted receipt.
        import time
        shapes = ("=" * 20000,
                  ("a=" * 10000),
                  "[" * 10000 + "password: hunter2secret"
                  + "]" * 9990,
                  ("token secret password api_key "
                   * 1000)[:20000],
                  ("https://x/" + "a=" * 10000)[:20000])
        for text in shapes:
            start = time.monotonic()
            redact(text)
            self.assertLess(time.monotonic() - start, 5,
                            text[:40])



class TestRound76Redaction(unittest.TestCase):
    def test_compound_assignment_and_quoted_label_secrets(self):
        # Compound assignment, the R arrows, a quoted
        # label with a bare value, a full-stop separator,
        # the small-form colons, an owner between label
        # and colon and the article-less reversed sentence
        # all leaked whole beside their plain twins, as
        # did every word after the first of a multiword
        # "api key:" value.
        secret = "hunter2secret"
        for text in ("password ?= " + secret,
                     "password += " + secret,
                     "password ||= " + secret,
                     "password ??= " + secret,
                     "password .= " + secret,
                     "token <- " + secret,
                     "token <<- " + secret,
                     "'password' " + secret,
                     '"password" ' + secret,
                     "password. " + secret,
                     "password\ufe55" + secret,
                     "password\u2236" + secret,
                     "password\ufe66" + secret,
                     "password\u2254" + secret,
                     "password for admin: " + secret,
                     "password (admin): " + secret,
                     secret + " is password",
                     secret + " (password)",
                     "Authorization: Bearer abc123\n"
                     " def456secret extra"):
            self.assertNotIn(secret, redact(text), text)
            self.assertNotIn("def456secret", redact(text),
                             text)
        for text in ("api key: correct horse battery",
                     "private key: correct horse battery",
                     "secret key: correct horse battery",
                     "pass: correct horse battery"):
            out = redact(text)
            self.assertNotIn("horse", out, text)
            self.assertNotIn("battery", out, text)
        for prose in ("token <- expired session",
                      "'password' reset flow",
                      "password. Reset flow follows",
                      "reset is password policy",
                      "hunter (password) field",
                      "password for admin: reset "
                      "instructions",
                      "password (admin): reset "
                      "instructions",
                      "token ||= expired"):
            self.assertEqual(redact(prose), prose, prose)

    def test_more_adversarial_summaries_stay_linear(self):
        # Hyphen, dot, dash, underscore, fullwidth and
        # bracket-link soups timed out past six seconds:
        # the auth-header, cookie, camel-key, email,
        # byte-array and fullwidth scans retried at every
        # offset, the credential gates scanned the whole
        # value token, and the CLI pattern tried a hundred
        # alternatives over text with no command in it.
        import time
        shapes = (("a-" * 10000),
                  ("a." * 10000),
                  ("-" * 20000),
                  ("_" * 20000),
                  ("\uff41" * 20000),
                  ("[password](" * 1800)[:20000],
                  ("a_password_" * 1800)[:20000],
                  ("password=" * 2200)[:20000],
                  ("?token=" * 2800)[:20000],
                  ("sk-" * 6600)[:20000])
        for text in shapes:
            start = time.monotonic()
            redact(text)
            self.assertLess(time.monotonic() - start, 5,
                            text[:40])

    def test_timestamp_slack_is_exact_and_cumulative(self):
        # Timedelta.days floors: 47 hours future or
        # backwards read as one day and passed, and
        # stepping back 23 hours at a time walked a
        # ledger back years inside the slack.
        from datetime import (datetime, timedelta,
                              timezone)
        from agent_receipts.core import canonical
        now = datetime.now(timezone.utc)

        def tampered_ok(offsets):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for index in range(len(offsets)):
                    record(root, title=f"t{index}")
                receipts = read_receipts(root)
                prev = GENESIS
                for receipt, hours in zip(receipts,
                                          offsets):
                    receipt["timestamp"] = (
                        now + timedelta(hours=hours)
                    ).isoformat()
                    receipt["prev_hash"] = prev
                    receipt["hash"] = receipt_hash(receipt)
                    prev = receipt["hash"]
                ledger_path(root).write_text(
                    "".join(canonical(r) + "\n"
                            for r in receipts))
                ok, _ = verify(root)
                return ok

        self.assertFalse(tampered_ok([47]))
        self.assertTrue(tampered_ok([23]))
        self.assertFalse(tampered_ok([0, -47]))
        self.assertFalse(tampered_ok(
            [0, -23, -46, -69, -92]))
        self.assertTrue(tampered_ok([-2, -1]))

    def test_implausibly_long_ledger_line_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            record(root, title="one")
            with ledger_path(root).open("a") as handle:
                handle.write("x" * 8_000_001 + "\n")
            ok, problems = verify(root)
            self.assertFalse(ok)
            self.assertTrue(any("implausibly long" in p
                                for p in problems))


class TestRound77Redaction(unittest.TestCase):
    def test_encoded_separator_with_space_value(self):
        # The %/&/backslash opening an encoded separator
        # folded as an exotic separator and redacted the
        # encoding as the value, leaving the password.
        for text in ("password%3A hunter2secret",
                     "password%253A hunter2secret",
                     "password&#58; hunter2secret",
                     "password&#x3a; hunter2secret",
                     "token%3D hunter2secret",
                     "password\\u003a hunter2secret",
                     "password\\x3a hunter2secret"):
            self.assertNotIn("hunter2secret",
                             redact(text), text)
        for prose in ("password & token rotation",
                      "secret & santa list",
                      "author%3D tehj"):
            self.assertEqual(redact(prose), prose, prose)

    def test_nested_credential_containers(self):
        # A container consumed as the outer value left
        # the inner password standing.
        for text in (
                '{"credentials": {"password": '
                '"hunter2secret"}}',
                '{"auth": {"token": "hunter2secret"}}',
                "'credentials': {'password': "
                "'hunter2secret'}",
                "auth => {token => hunter2secret}",
                '{"token": ["hunter2secret"]}',
                '{"credentials": [{"password": '
                '"hunter2secret"}]}'):
            self.assertNotIn("hunter2secret",
                             redact(text), text)

    def test_compound_bare_labels(self):
        # "private key passphrase X" ate "passphrase"
        # as the private key value and stranded X.
        for text in ("private key passphrase hunter2secret",
                     "ssh key passphrase hunter2secret"):
            self.assertNotIn("hunter2secret",
                             redact(text), text)
        prose = "private key rotation is scheduled"
        self.assertEqual(redact(prose), prose)

    def test_verified_url_host_must_resolve(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for url in ("https://-bad-.com/",
                        "https://example..com/",
                        "https://.example.com/"):
                with self.assertRaises(ValueError, msg=url):
                    record(root, title="t", urls=[url])
            receipt = record(
                root, title="t",
                urls=["https://example.com./x",
                      "https://localhost:3000/x"])
            self.assertEqual(len(receipt["verified_urls"]), 2)
            self.assertTrue(verify(root)[0])


    def test_dotted_and_unicode_dash_compound_labels(self):
        for text in ("api\u2011key: hunter2secret",
                     "api.key: hunter2secret",
                     "private/key: hunter2secret",
                     "password\uff5chunter2secret"):
            self.assertNotIn("hunter2secret",
                             redact(text), text)
        prose = "the api.key file is documented"
        self.assertEqual(redact(prose), prose)

    def test_verified_url_impossible_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for url in ("https://999.999.999.999/x",
                        "https://1.2.3.4.5/x",
                        "https://example.com:0/x",
                        "https://[v1.fe]/x"):
                with self.assertRaises(ValueError, msg=url):
                    record(root, title="t", urls=[url])
            receipt = record(
                root, title="t",
                urls=["https://192.168.1.1/x",
                      "https://v1.example.com/x"])
            self.assertEqual(len(receipt["verified_urls"]), 2)
            self.assertTrue(verify(root)[0])


    def test_fullwidth_joiners_heavy_arrows_modifier_colons(self):
        for text in ("api\uff3fkey: hunter2secret",
                     "api\uff0ekey: hunter2secret",
                     "api\uff0fkey: hunter2secret",
                     "private\uff3ckey: hunter2secret",
                     "api\u2022key: hunter2secret",
                     "api\tkey: hunter2secret",
                     "password \u21d2 hunter2secret",
                     "password \u2794 hunter2secret",
                     "password ->> hunter2secret",
                     "password \u02f8 hunter2secret",
                     "password \ua789 hunter2secret",
                     "password \u205d hunter2secret"):
            self.assertNotIn("hunter2secret",
                             redact(text), text)
        for prose in ("the api\uff3fkey file is documented",
                      "api\uff0ekey rotation policy",
                      "the password \u02f8 policy"):
            self.assertEqual(redact(prose), prose)

    def test_split_single_word_labels(self):
        # A single-word label split by a joiner leaked
        # whole beside the compound "api.key:" fold.
        for text in ("pass.word: hunter2secret",
                     "pass/word: hunter2secret",
                     "pass\\word: hunter2secret",
                     "pass\u2022word: hunter2secret",
                     "pass\uff0eword: hunter2secret",
                     "pass\uff0fword: hunter2secret",
                     "tok.en: hunter2secret",
                     "sec.ret: hunter2secret",
                     "pa.ss.word: hunter2secret",
                     "creden.tials: hunter2secret"):
            self.assertNotIn("hunter2secret",
                             redact(text), text)
        for prose in ("the pass.word file is documented",
                      "example.com: 8080 is the port",
                      "node.js: the runtime"):
            self.assertEqual(redact(prose), prose)

    def test_accented_labels_and_session_colon_redact(self):
        # A precomposed accent leaked whole beside its
        # combining-accent twin, and the framework session
        # names leaked with a colon beside their = forms.
        for text in ("p\u00e0ssword: hunter2secret",
                     "p\u00e4ssword: hunter2secret",
                     "t\u00f2ken: hunter2secret",
                     "s\u00e9cret: hunter2secret",
                     "\u00e0pi_key: hunter2secret",
                     "api_k\u00e9y: hunter2secret",
                     "passw\u00f8rd: hunter2secret",
                     "p%C3%A0ssword: hunter2secret",
                     '"p\\u00e0ssword": hunter2secret',
                     "sess\u00econ: abc123secretvalue",
                     "session: abc123secretvalue",
                     "laravel_session: abc123secretvalue",
                     "connect.sid: abc123secretvalue",
                     "PHPSESSID: abc123secretvalue"):
            self.assertNotIn("hunter2secret",
                             redact(text), text)
            self.assertNotIn("abc123secretvalue",
                             redact(text), text)
        for prose in ("the caf\u00e9 menu is documented",
                      "session: morning yoga",
                      "session: expired"):
            self.assertEqual(redact(prose), prose)

    def test_signing_key_names_redact(self):
        # gpg_key=/tls_key=/certificate_key= leaked whole
        # beside the redacted ssh_key=, in colon, space
        # and sentence forms alike.
        for text in ("gpg_key: abc123secretvalue",
                     "GPG_KEY=abc123secretvalue",
                     "pgp_key: abc123secretvalue",
                     "rsa_key: abc123secretvalue",
                     "tls_key: abc123secretvalue",
                     "ssl_key: abc123secretvalue",
                     "cert_key: abc123secretvalue",
                     "certificate_key: abc123secretvalue",
                     "gpg key: abc123secretvalue",
                     "the gpg key is abc123secretvalue",
                     "tls key abc123secretvalue",
                     "the ssh key is abc123secretvalue"):
            self.assertNotIn("abc123secretvalue",
                             redact(text), text)
        for prose in ("sort_key: abc123secretvalue",
                      "public_key: abc123secretvalue",
                      "cache_key: abc123secretvalue",
                      "the public key is documented"):
            self.assertEqual(redact(prose), prose)

    def test_store_key_names_redact_in_every_form(self):
        # vault_key=/kms_key=/root_key=/jwt_key= and
        # their store-key twins leaked whole beside the
        # redacted master_key=, and the quoted/XML/
        # two-argument twins named signing_key but not
        # the rest of the *_key family: {"ssh_key": ...}
        # and <master_key>...</master_key> leaked beside
        # their unquoted twins.
        for name in ("vault", "kms", "root", "jwt",
                     "webhook", "cookie", "keystore",
                     "truststore", "wallet", "database",
                     "db", "data", "session"):
            for text in (
                    f"{name}_key: abc123secretvalue",
                    f"{name} key: abc123secretvalue",
                    f"the {name} key is abc123secretvalue",
                    f"{name}_key abc123secretvalue"):
                self.assertNotIn("abc123secretvalue",
                                 redact(text), text)
        for name in ("ssh_key", "gpg_key", "master_key",
                     "encryption_key", "deploy_key",
                     "license_key", "product_key",
                     "app_key", "client_key", "shared_key",
                     "consumer_key", "account_key",
                     "vault_key", "wallet_key"):
            for text in (
                    '{"%s": "abc123secretvalue"}' % name,
                    "<%s>abc123secretvalue</%s>"
                    % (name, name),
                    "setenv('%s', 'abc123secretvalue')"
                    % name.upper()):
                self.assertNotIn("abc123secretvalue",
                                 redact(text), text)
        self.assertNotIn(
            "words secret",
            redact('master_key="two words secret"'))
        for prose in ("sort_key: abc123secretvalue",
                      "public_key: abc123secretvalue",
                      "primary_key: abc123secretvalue",
                      "foreign_key: abc123secretvalue",
                      "vault key rotation is monthly",
                      "session key handling guide",
                      '{"public_key": "abc123secretvalue"}',
                      '{"sort_key": "name"}'):
            self.assertEqual(redact(prose), prose)

    def test_algorithm_and_protocol_key_names(self):
        # The algorithm/protocol key under its own name
        # leaked whole beside rsa_key=/ssh_key=:
        # ecdsa_key=, ed25519_key=, aes_key=,
        # kerberos_key=, wireguard_key=, saml_key= and
        # ssh_host_key=, quoted and XML forms included.
        # pin_code=/otp_code= leaked beside pin=/otp=.
        for name in ("ecdsa", "ed25519", "x25519", "dsa",
                     "ec", "aes", "des", "chacha",
                     "kerberos", "ldap", "radius", "ipsec",
                     "wireguard", "openvpn", "vpn", "saml",
                     "oidc", "oauth", "host", "bitlocker",
                     "filevault"):
            for text in (
                    f"{name}_key: abc123secretvalue",
                    f"{name} key: abc123secretvalue",
                    f"the {name} key is abc123secretvalue",
                    '{"%s_key": "abc123secretvalue"}' % name,
                    "<%s_key>abc123secretvalue</%s_key>"
                    % (name, name)):
                self.assertNotIn("abc123secretvalue",
                                 redact(text), text)
        for text in ("ssh_host_key: abc123secretvalue",
                     '{"ssh_host_key": "abc123secretvalue"}',
                     "setenv('ECDSA_KEY', "
                     "'abc123secretvalue')",
                     'ecdsa_key="two words secret"',
                     "pin_code: 4321",
                     "otp_code: abc123secretvalue"):
            self.assertNotIn("abc123secretvalue",
                             redact(text), text)
            self.assertNotIn("4321", redact(text), text)
        for prose in ("sort_key: abc123secretvalue",
                      "public_key: abc123secretvalue",
                      "cache_key: abc123secretvalue",
                      "ecdsa key rotation is monthly",
                      "host key checking guide",
                      "monkey: banana"):
            self.assertEqual(redact(prose), prose)


class InitTests(unittest.TestCase):
    def test_init_does_not_call_a_broken_ledger_ready(self):
        # Init over a tampered or malformed ledger
        # printed "ready" and exited 0; the next record
        # then refused and verify failed.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(
                main(["--root", str(root), "init"]), 0)
            record(root, title="First receipt")
            self.assertEqual(
                main(["--root", str(root), "init"]), 0)
            ledger = ledger_path(root)
            ledger.write_text('{"tampered": true}\n')
            self.assertEqual(
                main(["--root", str(root), "init"]), 1)
            ledger.write_text("not json\n")
            self.assertEqual(
                main(["--root", str(root), "init"]), 2)
            ledger.write_text("\n\n")
            self.assertEqual(
                main(["--root", str(root), "init"]), 0)


class TestAnsibleVaultBody(unittest.TestCase):
    def test_vault_body_redacts_with_its_header(self):
        # The header redacted and the hex ciphertext
        # body under it was written to the ledger whole.
        vault = ("$ANSIBLE_VAULT;1.2;AES256;prod\n"
                 + "61" * 40 + "\n" + "62" * 40 + "\n"
                 + "63" * 8 + "\nnext line stays")
        out = redact(vault)
        self.assertNotIn("6161", out)
        self.assertNotIn("6262", out)
        self.assertNotIn("6363", out)
        self.assertIn("next line stays", out)
        # A header mention and non-hex prose after a
        # header are not a vault body.
        self.assertEqual(
            redact("header $ANSIBLE_VAULT;1.1;AES256 "
                   "mentioned"),
            "header [redacted] mentioned")
        self.assertIn(
            "not hex prose stays",
            redact("$ANSIBLE_VAULT;1.1;AES256\n"
                   "not hex prose stays"))


class TestEncryptedBlocks(unittest.TestCase):
    def test_age_gitcrypt_and_sops_blocks_redact(self):
        # An age encrypted file, a git-crypt key block
        # and a SOPS encrypted value have no PRIVATE
        # KEY wording and were written to the ledger
        # whole, beside the vault body already redacted.
        for sample in (
                "-----BEGIN AGE ENCRYPTED FILE-----\n"
                "SECRETAGEBODY\n"
                "-----END AGE ENCRYPTED FILE-----",
                "-----BEGIN AGE ENCRYPTED FILE-----\n"
                "SECRETAGEBODY",
                "-----BEGIN GITCRYPTKEY-----\n"
                "SECRETKEYMATERIAL\n"
                "-----END GITCRYPTKEY-----",
                "ENC[AES256_GCM,data:SECRETDATA123,"
                "iv:abc,tag:def,type:str]"):
            out = redact(sample)
            self.assertNotIn("SECRET", out, sample)
        # The age public recipient is meant to be
        # shared and stays readable.
        recipient = ("age1qqqqqqqqqqqqqqqqqqqqqqqqqqqq"
                     "qqqqqqqqqqqqqqqqqqqqsy96krd")
        self.assertEqual(redact(recipient), recipient)


class TestBech32SecretKeys(unittest.TestCase):
    def test_bech32_secret_keys_redact(self):
        # A lowercase age identity, an age plugin
        # identity and a Nostr nsec / ncryptsec are
        # bare bech32 credentials and leaked whole
        # beside the uppercase age form. The public
        # twins (age recipient, npub) stay readable.
        for sample in ("age-secret-key-1" + "q" * 58,
                       "AGE-PLUGIN-YUBIKEY-1" + "Q" * 58,
                       "nsec1" + "q" * 58,
                       "ncryptsec1" + "q" * 80):
            self.assertNotIn(sample, redact(sample),
                             sample[:20])
        for public in ("age1" + "q" * 58,
                       "npub1" + "q" * 58):
            self.assertEqual(redact(public), public)

    def test_extended_private_key_prefixes_redact(self):
        # yprv/zprv and the testnet, multisig, Litecoin and
        # Dogecoin prefixes are the same wallet tree as xprv
        # and leaked whole beside it. The public twins stay.
        for prefix in ("xprv", "yprv", "zprv", "Yprv", "Zprv",
                       "tprv", "uprv", "vprv", "Ltpv", "Mtpv",
                       "dgpv"):
            sample = prefix + "A" * 107
            self.assertNotIn(sample, redact(sample), prefix)
        for prefix in ("xpub", "zpub"):
            public = prefix + "A" * 107
            self.assertEqual(redact(public), public)


if __name__ == "__main__":
    unittest.main()
