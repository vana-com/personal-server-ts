//! Check the staged keeper settings without starting a guest.
use keeper::keeper::Settings;

fn parse(bytes: &[u8]) -> Result<Settings, String> {
    let settings: Settings = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    // The image installs one unprivileged user and one Node executable.
    if settings.node_user != 1000 {
        return Err("expected the image's Node user".into());
    }
    for (command, script) in
        [(&settings.front_command, "/app/front.mjs"), (&settings.user_command, "/app/person.mjs")]
    {
        if command.first().map(String::as_str) != Some("/usr/bin/node")
            || !command.ends_with(&[script.to_owned(), "/app/settings.json".to_owned()])
        {
            return Err(format!("expected a Node command for {script}"));
        }
    }
    Ok(settings)
}

fn main() -> Result<(), String> {
    let path = std::env::args().nth(1).expect("expected keeper.json");
    parse(&std::fs::read(path).map_err(|e| e.to_string())?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn staged() -> Value {
        let mut settings: Value =
            serde_json::from_str(include_str!("../../image/test/keeper.json")).unwrap();
        settings["hostPort"] = json!(8080);
        settings
    }

    #[test]
    fn requires_every_staged_field() {
        let settings = staged();
        assert!(parse(&serde_json::to_vec(&settings).unwrap()).is_ok());
        for field in settings.as_object().unwrap().keys() {
            let mut missing = settings.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(parse(&serde_json::to_vec(&missing).unwrap()).is_err(), "{field}");
        }
    }

    #[test]
    fn requires_the_image_user_and_both_node_commands() {
        for (field, value) in [
            ("frontCommand", json!([])),
            ("userCommand", json!([])),
            ("nodeUser", json!(0)),
            ("userCommand", json!(["/usr/bin/node", "/app/front.mjs", "/app/settings.json"])),
        ] {
            let mut settings = staged();
            settings[field] = value;
            assert!(parse(&serde_json::to_vec(&settings).unwrap()).is_err(), "{field}");
        }
    }
}
