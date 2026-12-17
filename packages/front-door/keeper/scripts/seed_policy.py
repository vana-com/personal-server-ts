"""Read the seed key settings as JSON on stdin and print the key policy."""
import hashlib
import json
import re
import sys


def policy(mode, *, admin, host, images=None, pcr3, pcr17, network, maker=None, makerImage=None):
    def extend(text):
        return hashlib.sha384(bytes(48) + text.encode()).hexdigest()

    roles = [admin, host] + ([] if maker is None else [maker])
    if len(set(roles)) != len(roles) or not all(
        re.fullmatch(r"arn:aws:iam::[0-9]{12}:role/[\w+=,.@/-]+", r) for r in roles
    ):
        raise ValueError("use separate IAM roles")
    if pcr3 != extend(host) or pcr17 != extend("front"):
        raise ValueError("wrong host or front measurement")
    if not re.fullmatch("[1-9][0-9]*", network):
        raise ValueError("expected a decimal chain ID")
    if mode == "create" and maker and images is None:
        role, action, approved = maker, "GenerateDataKey", [makerImage]
    elif mode == "read" and maker is None and makerImage is None:
        role, action, approved = host, "Decrypt", images
    else:
        raise ValueError("choose either maker or readers")
    if not isinstance(approved, list) or not approved or not all(
        isinstance(m, str) and re.fullmatch("[0-9a-f]{96}", m) and int(m, 16) for m in approved
    ):
        raise ValueError("expected nonzero PCR0 values")

    def allow(role, action):
        return {"Effect": "Allow", "Principal": {"AWS": role},
                "Action": "kms:" + action, "Resource": "*"}

    use = allow(role, action)
    use["Condition"] = {
        "StringEqualsIgnoreCase": {
            "kms:RecipientAttestation:PCR0": approved,
            "kms:RecipientAttestation:PCR3": pcr3,
            "kms:RecipientAttestation:PCR17": pcr17,
        },
        "StringEquals": {"kms:EncryptionContext:network": network,
                         "kms:EncryptionContext:purpose": "seed"},
        "ForAllValues:StringEquals": {"kms:EncryptionContextKeys": ["network", "purpose"]},
        "Null": {"kms:EncryptionContext:network": "false",
                 "kms:EncryptionContext:purpose": "false"},
    }
    return {"Version": "2012-10-17", "Statement": [allow(admin, "PutKeyPolicy"), use]}


if __name__ == "__main__":
    mode, = sys.argv[1:]
    print(json.dumps(policy(mode, **json.load(sys.stdin)), indent=2))
