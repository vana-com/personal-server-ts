import hashlib
import unittest

from seed_policy import policy


def role(name):
    return "arn:aws:iam::" + "0" * 12 + ":role/" + name


def pcr(text):
    return hashlib.sha384(bytes(48) + text.encode()).hexdigest()


HOST = role("host")
ADMIN = role("admin")
MAKER = role("maker")
IMAGES = ["ab" * 48, "cd" * 48]
CONFIG = dict(host=HOST, admin=ADMIN, pcr3=pcr(HOST), pcr17=pcr("front"),
              network="14800")


class Policy(unittest.TestCase):
    def test_admin_only_between_creation_and_reader_approval(self):
        self.assertEqual(policy("admin", admin=ADMIN), {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": ADMIN},
                           "Action": "kms:PutKeyPolicy", "Resource": "*"}],
        })

    def test_admin_mode_rejects_invalid_roles_and_seed_access_settings(self):
        for settings in [dict(admin="*"), dict(admin=[]), dict(admin=ADMIN, maker=MAKER),
                         dict(admin=ADMIN, images=IMAGES), CONFIG]:
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                policy("admin", **settings)

    def test_exact_permissions(self):
        for mode, images in [("create", ["ef" * 48]), ("read", IMAGES[:1]),
                             ("read", IMAGES[1:]), ("read", IMAGES)]:
            extra = dict(maker=MAKER, makerImage=images[0]) if mode == "create" else dict(images=images)
            result = policy(mode, **CONFIG, **extra)
            statements = result["Statement"]
            use = (MAKER, "kms:GenerateDataKey") if mode == "create" else (HOST, "kms:Decrypt")
            expected = [(ADMIN, "kms:PutKeyPolicy"), use]
            self.assertEqual([(s["Principal"], s["Action"]) for s in statements],
                             [({"AWS": r}, a) for r, a in expected])
            for s in statements:
                self.assertEqual((s["Effect"], s["Resource"]), ("Allow", "*"))
            for s in statements[1:]:
                self.assertEqual(s["Condition"], {
                    "StringEqualsIgnoreCase": {
                        "kms:RecipientAttestation:PCR0": images,
                        "kms:RecipientAttestation:PCR3": pcr(HOST),
                        "kms:RecipientAttestation:PCR17": pcr("front"),
                    },
                    "StringEquals": {"kms:EncryptionContext:network": "14800",
                                     "kms:EncryptionContext:purpose": "seed"},
                    "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["network", "purpose"]},
                    "Null": {"kms:EncryptionContext:network": "false",
                             "kms:EncryptionContext:purpose": "false"},
                })

    def test_roles_and_images(self):
        for change in [dict(images=[]), dict(images=["0" * 96]), dict(admin=HOST),
                       dict(maker=MAKER, makerImage="11" * 48), dict(pcr3=pcr(ADMIN)),
                       dict(network="other"), dict(pcr17=pcr("user"))]:
            with self.assertRaises(ValueError):
                policy("read", **{**CONFIG, "images": IMAGES, **change})
        for change in [dict(maker=HOST), dict(maker=ADMIN), dict(makerImage=None),
                       dict(images=IMAGES), dict(makerImage="0" * 96)]:
            with self.assertRaises(ValueError):
                policy("create", **{**CONFIG, "maker": MAKER, "makerImage": IMAGES[0], **change})


class Signer(unittest.TestCase):
    def test_relay_refuses_existing_seed_before_listening(self):
        import json
        from pathlib import Path
        import subprocess
        import sys
        import tempfile

        config = dict(keyId="key", region="example", encryptionContext={"purpose": "seed"})
        with tempfile.TemporaryDirectory() as work:
            settings = Path(work) / "seed.json"
            settings.write_text(json.dumps({**config, "ciphertext": "already-sealed"}))
            result = subprocess.run(
                [sys.executable, Path(__file__).with_name("seed_relay.py"), settings,
                 "unused", "guest", "host", "unused"], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn("existing seed", result.stderr)


    def test_sign_only_the_expected_body(self):
        import json
        from seed_relay import validate
        config = dict(keyId="key", encryptionContext={"network": "14800", "purpose": "seed"})
        recipient = dict(AttestationDocument="ZG9j", KeyEncryptionAlgorithm="RSAES_OAEP_SHA_256")
        request = dict(KeyId="key", NumberOfBytes=32, Recipient=recipient,
                       EncryptionContext=config["encryptionContext"])

        def body(**change):
            return json.dumps({**request, **change}, separators=(",", ":"), sort_keys=True).encode()

        validate(config, body())
        for bad in (body(Recipient=None), body(KeyId="other"), body(NumberOfBytes=64),
                    body(EncryptionContext={}), body(GrantTokens=[]),
                    body(Recipient={**recipient, "extra": 1}), body() + b"\n"):
            with self.assertRaises(ValueError):
                validate(config, bad)
