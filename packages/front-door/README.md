# Front door

The [front](src/front/README.md) accepts HTTPS and uses the [keeper](keeper/PROTOCOL.md)
to hand work to [person sandboxes](src/person/README.md). The [launcher](src/host/README.md)
starts the sandboxes and forwards traffic. The [image](image/README.md) fixes their
programs and settings.

## Seal the state table keys

Give a dedicated IAM user access only to this table. Allow GetItem, Query,
UpdateItem, PutItem, DeleteItem and ConditionCheckItem for the state adapter.
Keep administration and era initialization separate. Give the host **no**
DynamoDB access through its role, table policy or assumable roles. It needs
only the attestation-conditioned seed decrypt for this path. Keep IMDSv2
and the hop limit of one.

1. Follow the [seed ceremony](keeper/SEED.md). Save the verified maker output.
   Use its `dynamoPublicKey` for the same chain and seed commitment as the
   release. Never accept a public key from a launcher. Anyone with the seed
   can open these blobs, so never use the public test seed for live keys.
2. Build the sealer in `keeper/`. On a trusted offline machine, pass the two
   IAM values as a JSON object with string fields `accessKeyId` and
   `secretAccessKey` on stdin. Use a private pipe or protected temporary
   storage. Keep plaintext out of arguments, logs, source and build inputs.

   ```sh
   cargo build --locked --release --features seed-maker --bin seal-dynamo
   target/release/seal-dynamo "$VERIFIED_PUBLIC_KEY" "$REGION" "$TABLE" < keys.json
   ```

   Retain only the printed blob and securely dispose of the plaintext.
   The sealer needs neither AWS access nor the seed.

3. Put the output in the measured release settings under `dynamo.current`.
   The table and region must match the sealing inputs. Set `dynamoRegion` in
   the launcher to the same region. The launcher receives no IAM keys.
   Omit both DynamoDB settings for in-memory tests.

   ```json
   {
     "dynamo": {
       "region": "us-east-1",
       "tableName": "state",
       "current": "v1.REPLACE_WITH_SEALER_OUTPUT"
     }
   }
   ```

4. Review the sealed inputs before approving the image measurement. The
   public key lets anyone encrypt. PCR0 binds the chosen blobs to the
   approved programs. The keeper opens the selected set only after the
   attested seed decrypt and commitment check. Only front Node gets the
   plaintext over its local socket. It signs requests with SigV4 and
   checks the regional certificate using Node's bundled roots. The host
   sees TLS traffic and can interrupt it. No AWS profile or metadata is used.
   A missing key, a refused blob or an unreadable era prevents startup.

## Rotate without downtime

1. Keep the current IAM key enabled. Create the second key and seal it with
   the same verified public key, region and table. Add the blob as
   `dynamo.next` beside `current` in a new image.
2. Allow both image measurements in the seed policy. Start new hosts with
   matched front and person images while old hosts continue serving. On
   startup the front always selects `next` when present. It never retries
   under a different key. Check readiness and a real read and write before
   routing traffic. If either fails, keep traffic on the old hosts.
3. Drain old hosts. Remove the old measurement and disable the old IAM
   key. Removing a measurement alone leaves running guests able to sign.
   Verify reads and writes again, then delete the retired key.
4. Promote the new blob unchanged to `current` and remove `next` in the
   next approved build. Roll out and retire the overlap measurement as
   above. The sealing context excludes the slot so promotion needs no secret.
