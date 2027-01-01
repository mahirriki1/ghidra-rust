//! A private temporary B-tree derived only from validated evidence. Never open
//! an adjacent database supplied by the project or use any stored SQL.
use super::{ProjectIndex, cancelled};
use crate::headless::CancellationToken;
use crate::model::{CallAnalysis, DataAccess, DataProvenance, MAX_SEARCH_PAGE_RESULTS};
use rusqlite::Connection;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Direction {
    #[default]
    Incoming,
    Outgoing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum ReferenceKind {
    Call,
    Read,
    Write,
    Address,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference {
    pub owner: u64,
    pub site: u64,
    pub target: u64,
    pub kind: ReferenceKind,
    /// Width in bytes for a memory access, zero otherwise.
    pub width: u32,
    pub provenance: DataProvenance,
}

#[derive(Default)]
pub struct ReferencePage {
    pub rows: Vec<Reference>,
    pub more: bool,
}

pub(super) struct Lookup {
    db: Mutex<Connection>,
}

// Preserve unsigned ordering in both the SQLite primary and secondary keys.
fn sql_address(address: u64) -> i64 {
    (address ^ (1 << 63)) as i64
}
fn address(value: i64) -> u64 {
    value as u64 ^ (1 << 63)
}

impl Reference {
    fn values(self) -> [i64; 6] {
        [
            sql_address(self.owner),
            sql_address(self.site),
            sql_address(self.target),
            self.kind as i64,
            i64::from(self.width),
            i64::from(self.provenance == DataProvenance::Propagated),
        ]
    }
}

fn db_error(error: rusqlite::Error) -> String {
    format!("Temporary reference index: {error}")
}

impl Lookup {
    pub fn new(budget: u64) -> Result<Self, String> {
        // The empty SQLite filename requests an automatically deleted private
        // temporary file. Bound both the page cache and backing store.
        let db = Connection::open("").map_err(db_error)?;
        db.execute_batch(
            "PRAGMA page_size=4096;
             PRAGMA cache_size=-2048;
             PRAGMA temp_store=FILE;
             PRAGMA mmap_size=0;
             CREATE TABLE refs (
                 owner INTEGER, site INTEGER, target INTEGER, kind INTEGER,
                 width INTEGER, propagated INTEGER,
                 PRIMARY KEY (owner, site, target, kind, width, propagated)
             ) WITHOUT ROWID;
             CREATE INDEX incoming ON refs(target, owner, site, kind, width, propagated);",
        )
        .map_err(db_error)?;
        let pages = budget.min(512 * 1024 * 1024) / 4096;
        let actual: i64 = db
            .query_row(&format!("PRAGMA max_page_count={pages}"), [], |r| r.get(0))
            .map_err(db_error)?;
        if u64::try_from(actual) != Ok(pages) {
            return Err("Could not bound temporary reference storage".into());
        }
        Ok(Self { db: Mutex::new(db) })
    }

    pub fn extend(
        &self,
        evidence: &CallAnalysis,
        token: &CancellationToken,
        publish: impl FnOnce() -> Result<(), String>,
    ) -> Result<u64, String> {
        let mut db = self.db.lock().map_err(|_| "Reference index unavailable")?;
        let tx = db.transaction().map_err(db_error)?;
        let mut count = 0u64;
        {
            let mut insert = tx
                .prepare_cached("INSERT INTO refs VALUES(?,?,?,?,?,?)")
                .map_err(db_error)?;
            let mut add = |reference: Reference| -> Result<(), String> {
                if count.is_multiple_of(256) {
                    cancelled(token)?;
                }
                insert.execute(reference.values()).map_err(db_error)?;
                count += 1;
                Ok(())
            };
            for call in &evidence.references {
                add(Reference {
                    owner: call.caller,
                    site: call.address,
                    target: call.target,
                    kind: ReferenceKind::Call,
                    width: 0,
                    provenance: DataProvenance::InstructionLocal,
                })?;
            }
            if let Some(data) = &evidence.data {
                for access in &data.references {
                    add(Reference {
                        owner: access.function,
                        site: access.address,
                        target: access.target,
                        kind: match access.access {
                            DataAccess::Read => ReferenceKind::Read,
                            DataAccess::Write => ReferenceKind::Write,
                        },
                        width: access.size,
                        provenance: access.provenance,
                    })?;
                }
            }
            if let Some(addresses) = &evidence.addresses {
                for pointer in &addresses.references {
                    add(Reference {
                        owner: pointer.function,
                        site: pointer.address,
                        target: pointer.target,
                        kind: ReferenceKind::Address,
                        width: 0,
                        provenance: pointer.provenance,
                    })?;
                }
            }
        }
        cancelled(token)?;
        publish()?;
        tx.commit().map_err(db_error)?;
        Ok(count)
    }
}

impl ProjectIndex {
    /// Look up one exact target or one owning function. For the next page
    /// pass the preceding page's last row. No offset scan or global row cap.
    pub fn references(
        &self,
        direction: Direction,
        entry: u64,
        after: Option<Reference>,
    ) -> Result<ReferencePage, String> {
        let (column, order) = match direction {
            Direction::Incoming => ("target", "owner,site,kind,width,propagated"),
            Direction::Outgoing => ("owner", "site,target,kind,width,propagated"),
        };
        let mut params = vec![sql_address(entry)];
        let mut sql =
            format!("SELECT owner,site,target,kind,width,propagated FROM refs WHERE {column}=?");
        if let Some(previous) = after {
            let [owner, site, target, kind, width, prop] = previous.values();
            let (key, tuple) = match direction {
                Direction::Incoming => (target, [owner, site, kind, width, prop]),
                Direction::Outgoing => (owner, [site, target, kind, width, prop]),
            };
            if key != params[0] {
                return Err("Reference cursor belongs to a different address".into());
            }
            params.extend(tuple);
            sql.push_str(&format!(" AND ({order}) > (?,?,?,?,?)"));
        }
        sql.push_str(&format!(
            " ORDER BY {order} LIMIT {}",
            MAX_SEARCH_PAGE_RESULTS + 1
        ));
        let db = self
            .refs
            .db
            .lock()
            .map_err(|_| "Reference index unavailable")?;
        let mut statement = db.prepare_cached(&sql).map_err(db_error)?;
        let mut rows = statement
            .query(rusqlite::params_from_iter(params))
            .map_err(db_error)?;
        let mut page = ReferencePage::default();
        while let Some(row) = rows.next().map_err(db_error)? {
            if page.rows.len() == MAX_SEARCH_PAGE_RESULTS {
                page.more = true;
                break;
            }
            page.rows.push(Reference {
                owner: address(row.get(0).map_err(db_error)?),
                site: address(row.get(1).map_err(db_error)?),
                target: address(row.get(2).map_err(db_error)?),
                kind: match row.get::<_, i64>(3).map_err(db_error)? {
                    0 => ReferenceKind::Call,
                    1 => ReferenceKind::Read,
                    2 => ReferenceKind::Write,
                    3 => ReferenceKind::Address,
                    _ => return Err("Invalid indexed reference kind".into()),
                },
                width: row.get(4).map_err(db_error)?,
                provenance: if row.get(5).map_err(db_error)? {
                    DataProvenance::Propagated
                } else {
                    DataProvenance::InstructionLocal
                },
            });
        }
        Ok(page)
    }
}
