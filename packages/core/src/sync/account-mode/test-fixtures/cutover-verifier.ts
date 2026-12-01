// Independent verifier fixture: fixed ActivateOwnerStreamSync wire contract.
import { recoverTypedDataAddress, type Address, type Hex } from "viem";
export async function cutoverSigner(
  message: {
    ownerAddress: Address;
    policyVersion: bigint;
    policyHash: Hex;
    deadline: bigint;
  },
  signature: Hex,
) {
  return recoverTypedDataAddress({
    domain: {
      name: "Vana Data Portability",
      version: "1",
      chainId: 14800n,
      verifyingContract: "0x1111111111111111111111111111111111111111",
    },
    types: {
      ActivateOwnerStreamSync: [
        { name: "ownerAddress", type: "address" },
        { name: "policyVersion", type: "uint256" },
        { name: "policyHash", type: "bytes32" },
        { name: "deadline", type: "uint256" },
      ],
    },
    primaryType: "ActivateOwnerStreamSync",
    message,
    signature,
  });
}
