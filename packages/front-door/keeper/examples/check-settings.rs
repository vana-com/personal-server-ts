//! Check the staged keeper settings without starting a guest.
use keeper::keeper::Settings;

fn parse(bytes: &[u8]) -> Result<Settings, String> {
    let settings: Settings = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    // The image installs one unprivileged user and one Node executable.
    if settings.node_user != 1000 {
        return Err("expected the image's Node user".into());
    }
    if settings.front_command != ["/usr/bin/node", "/app/front.mjs", "/app/settings.json"]
        && settings.front_command
            != ["/usr/bin/node", "/app/front.mjs", "/app/settings.json", "--initialize-era"]
    {
        return Err("unexpected frontCommand".into());
    }
    if settings.user_command
        != ["/usr/bin/node", "--max-old-space-size=160", "/app/person.mjs", "/app/settings.json"]
    {
        return Err("unexpected userCommand".into());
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
    fn rejects_extra_node_arguments() {
        for field in ["frontCommand", "userCommand"] {
            let mut settings = staged();
            settings[field].as_array_mut().unwrap().insert(1, json!("--version"));
            assert!(parse(&serde_json::to_vec(&settings).unwrap()).is_err(), "{field}");
        }
    }

    #[test]
    fn requires_the_image_user_and_both_node_commands() {
        for (field, value) in [
            ("frontCommand", json!([])),
            ("userCommand", json!([])),
            ("nodeUser", json!(0)),
            ("userCommand", json!(["/usr/bin/node", "/app/person.mjs", "/app/settings.json"])),
            (
                "userCommand",
                json!([
                    "/usr/bin/node",
                    "--max-old-space-size=320",
                    "/app/person.mjs",
                    "/app/settings.json"
                ]),
            ),
            ("userCommand", json!(["/usr/bin/node", "/app/front.mjs", "/app/settings.json"])),
        ] {
            let mut settings = staged();
            settings[field] = value;
            assert!(parse(&serde_json::to_vec(&settings).unwrap()).is_err(), "{field}");
        }
    }
}
