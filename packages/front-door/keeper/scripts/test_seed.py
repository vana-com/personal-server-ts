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
              images=IMAGES, network="14800")


class Policy(unittest.TestCase):
    def test_exact_permissions(self):
        for temporary in (False, True):
            extra = dict(maker=MAKER, makerImage="ef" * 48) if temporary else {}
            result = policy(**CONFIG, **extra)
            statements = result["Statement"]
            expected = [(ADMIN, "kms:PutKeyPolicy"), (HOST, "kms:Decrypt")]
            if temporary:
                expected.append((MAKER, "kms:GenerateDataKey"))
            self.assertEqual([(s["Principal"], s["Action"]) for s in statements],
                             [({"AWS": r}, a) for r, a in expected])
            for s in statements:
                self.assertEqual((s["Effect"], s["Resource"]), ("Allow", "*"))
            for s in statements[1:]:
                images = IMAGES if s["Action"] == "kms:Decrypt" else ["ef" * 48]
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

    def test_role_and_image_separation(self):
        for change in [dict(images=[]), dict(images=["0" * 96]), dict(admin=HOST),
                       dict(maker=HOST, makerImage="11" * 48), dict(maker=MAKER),
                       dict(maker=MAKER, makerImage=IMAGES[0]), dict(pcr3=pcr(ADMIN)),
                       dict(network="other"), dict(pcr17=pcr("user"))]:
            with self.assertRaises(ValueError):
                policy(**{**CONFIG, **change})


class Relay(unittest.TestCase):
    def test_one_action_per_run(self):
        from seed_relay import relay
        from unittest.mock import Mock
        kms = Mock()
        seed = dict(keyId="key", encryptionContext={"network": "14800", "purpose": "seed"})
        request = dict(blob="seed", attestationDocument="ZG9j")
        args = dict(KeyId="key", EncryptionContext=seed["encryptionContext"],
                    Recipient=dict(KeyEncryptionAlgorithm="RSAES_OAEP_SHA_256",
                                   AttestationDocument=b"doc"))
        answer = dict(CiphertextBlob=b"blob", CiphertextForRecipient=b"sealed")
        kms.generate_data_key.return_value = kms.decrypt.return_value = answer
        make = "/v1/kms/generate-data-key"
        check = "/v1/kms/decrypt"
        result = relay(kms, seed, "make", make, request)
        self.assertEqual(result, dict(ciphertext="YmxvYg==", ciphertextForRecipient="c2VhbGVk"))
        kms.generate_data_key.assert_called_once_with(**args, NumberOfBytes=32)
        seed["ciphertext"] = result["ciphertext"]
        self.assertEqual(relay(kms, seed, "check", check, request),
                         dict(ciphertextForRecipient="c2VhbGVk"))
        kms.decrypt.assert_called_once_with(**args, CiphertextBlob=b"blob")
        with self.assertRaises(ValueError):
            relay(kms, seed, "check", make, request)
        answer["Plaintext"] = b"unexpected"
        with self.assertRaises(ValueError):
            relay(kms, seed, "check", check, request)
