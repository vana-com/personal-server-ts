import { S3 } from "@aws-sdk/client-s3";
import { installChain, publishRequest } from "./certificates.js";
import { readConfig } from "./config.js";

async function main([action, path, uri, hostname, ...extra]: string[]) {
  const publish = action === "publish" && hostname === undefined;
  if (
    !path ||
    !uri ||
    extra.length ||
    (!publish && !(action === "install" && hostname))
  ) {
    console.error(
      "Usage: certificates.cjs publish CONFIG S3_URI | install CONFIG S3_URI HOSTNAME",
    );
    process.exitCode = 2;
    return;
  }
  const config = await readConfig(path);
  const s3 = new S3({});
  try {
    if (publish) await publishRequest(config, uri, s3);
    else await installChain(config, uri, hostname, s3);
  } finally {
    s3.destroy();
  }
}

main(process.argv.slice(2)).catch(() => {
  // Neither socket content nor SDK error details belong in the journal.
  console.error("Certificate exchange failed");
  process.exitCode = 1;
});
