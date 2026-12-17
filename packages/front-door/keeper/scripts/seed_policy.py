"""Read the seed key settings as JSON on stdin and print the key policy."""
import hashlib
import json
import re
import sys


def policy(*, admin, host, images, pcr3, pcr17, network, maker=None, makerImage=None):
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
    if (maker is None) != (makerImage is None) or makerImage in images:
        raise ValueError("use a separate maker image and role together")
    measurements = images + ([] if makerImage is None else [makerImage])
    if not images or not all(re.fullmatch("[0-9a-f]{96}", m) and int(m, 16)
                             for m in measurements):
        raise ValueError("expected nonzero PCR0 values")

    def allow(role, action, approved=None):
        statement = {"Effect": "Allow", "Principal": {"AWS": role},
                     "Action": "kms:" + action, "Resource": "*"}
        if approved:
            statement["Condition"] = {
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
        return statement

    statements = [allow(admin, "PutKeyPolicy"), allow(host, "Decrypt", images)]
    if maker:
        statements.append(allow(maker, "GenerateDataKey", [makerImage]))
    return {"Version": "2012-10-17", "Statement": statements}


if __name__ == "__main__":
    print(json.dumps(policy(**json.load(sys.stdin)), indent=2))
