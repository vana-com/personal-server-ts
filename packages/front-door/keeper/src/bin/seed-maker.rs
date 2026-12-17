use base64::{engine::general_purpose::STANDARD, Engine};
use keeper::{seed, wire::Refusal};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Answer {
    ciphertext: String,
    ciphertext_for_recipient: String,
}

fn main() -> std::process::ExitCode {
    keeper::one_shot::run(|nsm, input| {
        let (key, response) = seed::request(nsm, input.host, "/v1/kms/generate-data-key")?;
        let (_, body) = response
            .strip_prefix("HTTP/1.1 200 ")
            .and_then(|s| s.split_once("\r\n\r\n"))
            .ok_or(Refusal::Failed)?;
        let answer: Answer = serde_json::from_str(body)?;
        let decode = |s| STANDARD.decode(s).map_err(|_| Refusal::Failed);
        if decode(&answer.ciphertext)?.is_empty() {
            return Err(Refusal::Failed);
        }
        let cms = decode(&answer.ciphertext_for_recipient)?;
        let (commitment, root) = seed::public_values(&key, &cms, input.chain)?;
        Ok(json!({
            "chainId": input.chain,
            "ciphertext": answer.ciphertext,
            "seedCommitment": hex::encode(commitment),
            "kmsRootPubkey": hex::encode(root),
        })
        .to_string())
    })
}
