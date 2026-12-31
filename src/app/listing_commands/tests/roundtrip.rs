//! Drive the public command decoder, worker, protected project writer and a
//! fresh reader with the same original PE/ELF bytes as the desktop test.
use crate::headless::{Analyzer, Command, ErrorCode, Input, Options};
use serde_json::{Value, json};
use std::path::Path;

fn run(api: &mut Analyzer, command: Value) -> Value {
    let command: Command = serde_json::from_value(command).unwrap();
    serde_json::to_value(api.execute(command).unwrap()).unwrap()
}

fn edit(api: &mut Analyzer, operation: Value) -> Value {
    run(api, json!({"kind":"edit_listing","edit":operation}))
}

pub(super) fn headless_edits(binary: &Path, directory: &Path, main: u64, data: u64) {
    let worker = crate::app::test_worker().unwrap();
    for embed_binary in [false, true] {
        let path = directory.join(format!("headless-{embed_binary}.grproj"));
        let mut api = Analyzer::open(
            Input::Binary(binary.to_owned()),
            &worker,
            Options {
                output_project: Some(path.clone()),
                allow_listing_edits: true,
                ..Default::default()
            },
        )
        .unwrap();
        let span =
            |offset: u64, len: u64| json!({"start":data + offset, "end":data + offset + len});
        let mut replies = Vec::new();
        let stream = [
            json!({"api_version":1,"id":1,"command":{"kind":"hello"}}),
            json!({"api_version":2,"id":2,"command":{"kind":"hello"}}),
            json!({"api_version":1,"id":3,"command":{"kind":"edit_listing","edit":{"operation":"clear","span":span(0,4)}}}),
            json!({"api_version":2,"id":4,"command":{"kind":"edit_listing","edit":{"operation":"undo"}}}),
        ].map(|v| v.to_string()).join("\n");
        crate::headless::protocol::serve(stream.as_bytes(), &mut replies, &mut api).unwrap();
        let replies: Vec<Value> = String::from_utf8(replies)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(replies.len(), 4);
        assert_eq!(
            replies[0]["result"]["commands"],
            json!(crate::headless::queries::COMMANDS)
        );
        assert_eq!(replies[1]["api_version"], 2);
        assert!(
            replies[1]["result"]["commands"]
                .as_array()
                .unwrap()
                .contains(&json!("edit_listing"))
        );
        assert_eq!(replies[2]["error"]["code"], "invalid_request");
        assert_eq!(replies[3]["api_version"], 2);
        assert_eq!(replies[3]["error"]["code"], "invalid_request");
        let item = json!({"span":span(76,8), "format":{"kind":"string","encoding":"utf32_be","terminated":true}});
        let preview = run(&mut api, json!({"kind":"preview_data","item":item}));
        assert_eq!(preview["value"]["text"], "A");
        assert_eq!(preview["item"]["span"], span(76, 8));
        assert!(run(&mut api, json!({"kind":"data","address":data+76}))["definition"].is_null());
        let bad = json!({"kind":"edit_listing","edit":{"operation":"define","item":{
            "span":span(76,4),"format":{"kind":"string","encoding":"utf32_be","terminated":true}
        }}});
        assert_eq!(
            api.execute(serde_json::from_value(bad).unwrap())
                .unwrap_err()
                .code,
            ErrorCode::CommandFailed
        );
        let response = edit(&mut api, json!({"operation":"define","item":item}));
        assert_eq!(response["can_undo"], true);
        assert_eq!(response["can_redo"], false);
        for (width, order, expected) in [
            (2, "big", 256),
            (4, "big", 0x01000200),
            (4, "little", 0x00020001),
        ] {
            let word = run(
                &mut api,
                json!({"kind":"preview_data","item":{
                    "span":span(64,width),"format":{"kind":"pointer","width":width,"order":order}
                }}),
            );
            assert_eq!(word["value"]["values"][0], expected);
        }
        let pointers = json!({"operation":"define","item":{
            "span":span(24,40),"format":{"kind":"pointer","width":8,"order":"little"}
        }});
        edit(&mut api, pointers.clone());
        let xrefs = |api: &mut Analyzer| {
            run(
                api,
                json!({"kind":"xrefs","address":main,"direction":"to","limit":1}),
            )
        };
        let first_page = xrefs(&mut api);
        let next = &first_page["next"];
        assert!(next.is_string());
        let after_undo = edit(&mut api, json!({"operation":"undo"}));
        assert_eq!(after_undo["can_redo"], true);
        let stale = json!({"kind":"xrefs","address":main,"direction":"to","cursor":next});
        assert!(api.execute(serde_json::from_value(stale).unwrap()).is_err());
        let malformed = json!({"kind":"edit_listing","edit":{
            "operation":"array","span":span(64,12),"element":{"builtin":"uint16_t"},"dimensions":[2,0]
        }});
        assert!(
            api.execute(serde_json::from_value(malformed).unwrap())
                .is_err()
        );
        edit(&mut api, json!({"operation":"redo"}));
        assert_eq!(xrefs(&mut api)["references"][0]["kind"], "pointer");
        edit(&mut api, json!({"operation":"undo"}));
        let array = edit(
            &mut api,
            json!({
                "operation":"array","span":span(64,12),"element":{"builtin":"uint16_t"},"dimensions":[2,3]
            }),
        );
        assert_eq!(array["can_redo"], false);
        assert!(
            api.execute(
                serde_json::from_value(json!({"kind":"edit_listing","edit":{"operation":"redo"}}))
                    .unwrap()
            )
            .is_err()
        );
        edit(&mut api, pointers);
        let created = edit(
            &mut api,
            json!({"operation":"function","entry":main+64,"create":true,
            "selection":{"mode":"flow","entry":main+64}}),
        );
        assert_eq!(created["refreshed_functions"], 1);
        edit(&mut api, json!({"operation":"clear","span":span(0,4)}));
        assert!(!path.exists(), "edits and previews are memory-only");
        run(
            &mut api,
            json!({"kind":"save_project","embed_binary":embed_binary}),
        );
        drop(api);
        let project = || Input::Project {
            path: path.clone(),
            external_binary: (!embed_binary).then(|| binary.to_owned()),
        };
        let mut reader = Analyzer::open(project(), &worker, Options::default()).unwrap();
        for command in [
            json!({"kind":"preview_data","item":item}),
            json!({"kind":"edit_listing","edit":{"operation":"clear","span":span(76,8)}}),
        ] {
            let err = reader
                .execute(serde_json::from_value(command).unwrap())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidRequest);
        }
        assert_eq!(
            run(&mut reader, json!({"kind":"data","address":data+76}))["definition"]["preview"],
            "A"
        );
        drop(reader);
        let mut reopened = Analyzer::open(
            project(),
            &worker,
            Options {
                allow_listing_edits: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            run(&mut reopened, json!({"kind":"data","address":data+76}))["definition"]["preview"],
            "A"
        );
        assert_eq!(
            run(&mut reopened, json!({"kind":"data","address":data+69}))["definition"]["size"],
            12
        );
        assert_eq!(
            run(&mut reopened, json!({"kind":"data","address":data+75}))["definition"]["element"],
            json!({"address":data+74,"size":2,"indices":[1,2]})
        );
        assert_eq!(xrefs(&mut reopened)["references"][0]["kind"], "pointer");
        let restored = edit(
            &mut reopened,
            json!({"operation":"allow_analysis","span":span(0,4)}),
        );
        assert_eq!(restored["address"], data);
        assert_eq!(
            run(&mut reopened, json!({"kind":"function","address":main+64}))["analysis"]["view"]["address"],
            main + 64
        );
    }
}
