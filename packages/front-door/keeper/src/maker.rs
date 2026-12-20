//! Only the maker image can turn an uncommitted KMS answer into seed metadata.
use crate::attest::{self, Clock, Nsm, PURPOSE_SEED, ROLE_PCR};
use crate::handoff::FRONT;
use crate::wire::{sha256, Refusal};
use base64::{engine::general_purpose::STANDARD, Engine};
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslConnector, SslMethod, SslVersion};
use openssl::x509::{store::X509StoreBuilder, X509};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn decode(value: &Value) -> Result<Vec<u8>, Refusal> {
    STANDARD.decode(value.as_str().ok_or(Refusal::Failed)?).map_err(|_| Refusal::Failed)
}

fn digest(values: &Value) -> [u8; 32] {
    sha256(format!("keeper-seed-output-v1:{values}").as_bytes())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Output {
    values: Value,
    attestation_document: String,
}

pub fn verify(input: &[u8], image: &[u8; 48]) -> Result<Value, Refusal> {
    let output: Output = serde_json::from_slice(input)?;
    let doc = STANDARD.decode(output.attestation_document).map_err(|_| Refusal::Failed)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| Refusal::Clock)?;
    let claims = attest::authenticated(&doc, image, now.as_millis() as i64)?;
    let hash = digest(&output.values);
    if claims.user_data.as_deref().map(Vec::as_slice) != Some(hash.as_slice()) {
        return Err(Refusal::WrongPurpose);
    }
    let public = output.values["dynamoPublicKey"].as_str().ok_or(Refusal::NoPk)?;
    hex::decode_to_slice(public, &mut [0; 32]).map_err(|_| Refusal::NoPk)?;
    Ok(output.values)
}

pub fn make(
    nsm: &dyn Nsm,
    settings: &crate::keeper::Settings,
    arn: &str,
    forward: SocketAddr,
    roots: &[u8],
    host: &mut (impl Read + Write),
) -> Result<Value, Refusal> {
    // Only a fresh maker image may request GenerateDataKey. Reader images
    // already carry a commitment and must never create another seed.
    if settings.seed_commitment != [0; 32] {
        return Err(Refusal::SeedAlreadySet);
    }
    let chain = settings.chain_id;
    let parts: Vec<_> = arn.split(':').collect();
    let ["arn", "aws", "kms", region, _, resource] = parts[..] else { return Err(Refusal::Failed) };
    if !resource.starts_with("key/")
        || region.is_empty()
        || !region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Refusal::Failed);
    }
    let domain = format!("kms.{region}.amazonaws.com");
    attest::measure_and_lock(nsm, ROLE_PCR, FRONT.as_bytes())?;
    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let recipient = attest::document(nsm, PURPOSE_SEED, None, Some(&key.public_key_to_der()?))?;
    let context = json!({"network":chain.to_string(),"purpose":"seed"});
    let body = json!({
        "KeyId": arn, "NumberOfBytes": 32, "EncryptionContext": context,
        "Recipient": {
            "KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256",
            "AttestationDocument": STANDARD.encode(recipient)
        }
    })
    .to_string();
    writeln!(host, "{body}")?;
    let headers = headers(host)?;
    let mut store = X509StoreBuilder::new()?;
    for cert in X509::stack_from_pem(roots)? {
        store.add_cert(cert)?;
    }
    let mut tls = SslConnector::builder(SslMethod::tls_client())?;
    tls.set_cert_store(store.build());
    tls.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    let wait = Duration::from_secs(15);
    let socket = TcpStream::connect_timeout(&forward, wait)?;
    socket.set_read_timeout(Some(wait))?;
    socket.set_write_timeout(Some(wait))?;
    // Set the verification time from Nitro after waiting for the host.
    let clock = Clock::default();
    clock.check(nsm, i64::MAX)?;
    tls.verify_param_mut().set_time(clock.now_ms()? / 1000);
    let mut stream = tls.build().connect(&domain, socket).map_err(|_| Refusal::Failed)?;
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: {domain}\r\nContent-Type: application/x-amz-json-1.1\r\n\
         X-Amz-Target: TrentService.GenerateDataKey\r\n{headers}Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )?;
    let answer = response(stream)?;
    if answer["KeyId"] != arn
        || (!answer["Plaintext"].is_null() && answer["Plaintext"] != "")
        || decode(&answer["CiphertextBlob"])?.is_empty()
    {
        return Err(Refusal::Failed);
    }
    let cms = decode(&answer["CiphertextForRecipient"])?;
    let public = crate::seed::public_values(&key, &cms, chain)?;
    let values = json!({
        "chainId": chain, "keyId": arn, "encryptionContext": context,
        "ciphertext": answer["CiphertextBlob"], "seedCommitment": hex::encode(public.commitment),
        "kmsRootPubkey": hex::encode(public.root), "dynamoPublicKey": hex::encode(public.dynamo)
    });
    let proof = attest::document(nsm, &digest(&values), None, None)?;
    Ok(json!({"values":values,"attestationDocument":STANDARD.encode(proof)}))
}

fn headers(reader: impl Read) -> Result<String, Refusal> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Signed {
        #[serde(rename = "Authorization")]
        auth: String,
        #[serde(rename = "X-Amz-Date")]
        date: String,
        #[serde(rename = "X-Amz-Security-Token")]
        token: String,
    }
    let mut line = String::new();
    BufReader::new(reader.take(16384)).read_line(&mut line)?;
    let Signed { auth, date, token } = serde_json::from_str(&line)?;
    if !line.ends_with('\n')
        || !auth.starts_with("AWS4-HMAC-SHA256 ")
        || auth.len() > 2048
        || date.len() != 16
        || !date.bytes().enumerate().all(|(i, b)| match i {
            8 => b == b'T',
            15 => b == b'Z',
            _ => b.is_ascii_digit(),
        })
        || token.is_empty()
        || token.len() > 8192
        || !auth.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Refusal::Failed);
    }
    Ok(format!("Authorization: {auth}\r\nX-Amz-Date: {date}\r\nX-Amz-Security-Token: {token}\r\n"))
}

fn response(stream: impl Read) -> Result<Value, Refusal> {
    let mut input = BufReader::new(stream.take(65536));
    let mut line = String::new();
    input.read_line(&mut line)?;
    if !line.starts_with("HTTP/1.1 200 ") {
        return Err(Refusal::Failed);
    }
    let mut length = None;
    loop {
        line.clear();
        input.read_line(&mut line)?;
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').ok_or(Refusal::Failed)?;
        if name.eq_ignore_ascii_case("Content-Length") {
            length = value.trim().parse::<usize>().ok();
        }
    }
    let mut data = vec![0; length.filter(|len| *len <= 65536).ok_or(Refusal::Failed)?];
    input.read_exact(&mut data)?;
    Ok(serde_json::from_slice(&data)?)
}

#[cfg(test)]
#[test]
fn only_bounded_single_line_signature_fields() {
    let signed = json!({"Authorization":"AWS4-HMAC-SHA256 test","X-Amz-Date":"20261217T000000Z","X-Amz-Security-Token":"token"});
    for (field, value) in [
        ("Host", "other"),
        ("X-Amz-Date", "not-a-date-ever!"),
        ("Authorization", "Basic unknown"),
        ("Authorization", "AWS4-HMAC-SHA256 x\r\nHost: other"),
        ("X-Amz-Security-Token", "x\ny"),
        ("X-Amz-Security-Token", &"a".repeat(8193)),
        ("Authorization", &format!("AWS4-HMAC-SHA256 {}", "a".repeat(2048))),
    ] {
        let mut bad = signed.clone();
        bad[field] = json!(value);
        assert!(headers(format!("{bad}\n").as_bytes()).is_err(), "{field}");
    }
}
