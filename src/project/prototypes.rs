//! Only an extended prototype needs a separate record. A project can
//! independently use version 9 for listing edits or type provenance.
use super::{encode, read_blob, records, session};
use crate::session::Session;
use crate::signatures::{FunctionSignature, MAX_SIGNATURE_BYTES, MAX_SIGNATURES};
use rusqlite::Connection;
use serde::Deserialize;

#[derive(Deserialize)]
struct Prototypes(
    #[serde(deserialize_with = "crate::bounded::vec::<_, _, MAX_SIGNATURES>")]
    Vec<FunctionSignature>,
);

pub(super) struct Encoded {
    pub annotations: Vec<u8>,
    pub prototypes: Option<Vec<u8>>,
}

pub(super) fn split(session: &Session) -> Result<Encoded, String> {
    let mut copy;
    let (annotations, prototypes) = if session.needed_version() == 4 {
        copy = session.clone();
        let signatures = std::mem::take(&mut copy.signatures);
        (&copy, Some(encode(&signatures, MAX_SIGNATURE_BYTES)?))
    } else if session.version == 4 {
        // The JSON session itself never downgrades after undo or removal.
        // A project with only legacy edits can still be opened by older readers.
        copy = session.clone();
        copy.version = 3;
        (&copy, None)
    } else {
        (session, None)
    };
    Ok(Encoded {
        annotations: encode(annotations, session::MAX_SESSION_BYTES as usize)?,
        prototypes,
    })
}

pub(super) fn load(db: &Connection, annotations: &[u8]) -> Result<Session, String> {
    let mut session: Session = serde_json::from_slice(annotations)
        .map_err(|e| format!("Invalid project annotations: {e}"))?;
    if let Some(bytes) = read_blob(db, records::PROTOTYPES, MAX_SIGNATURE_BYTES)? {
        if session.version != 4 || !session.signatures.is_empty() {
            return Err(
                "Separate prototypes require version 4 annotations without inline signatures"
                    .into(),
            );
        }
        session.signatures = serde_json::from_slice::<Prototypes>(&bytes)
            .map_err(|e| format!("Invalid project prototypes: {e}"))?
            .0;
        if session.needed_version() != 4 {
            return Err("The prototypes record must contain an extended signature".into());
        }
    } else if session.version == 4 {
        return Err("Version 4 project annotations require a prototypes record".into());
    }
    session.validate()?;
    Ok(session)
}
