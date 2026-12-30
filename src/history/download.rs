//! Stream complete JSON records from a pinned, read-only snapshot.
use super::{BATCH, Filters, MAX_ROWS, Map, Report, bad, row_json};
use anyhow::{Result, ensure};
use axum::body::{Body, Bytes};
use futures_util::{
    StreamExt,
    stream::{once, unfold},
};
use rusqlite::InterruptHandle;
use serde_json::json;
use std::{
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    sync::mpsc::{self, error::TrySendError},
    time::timeout,
};

const CHUNK: usize = 64 * 1024;
const TRUNCATED: &[u8] = br#"],"truncated":true}"#;

pub struct Download {
    chunks: mpsc::Sender<Bytes>,
    interrupt: Arc<OnceLock<InterruptHandle>>,
    wait: Duration,
}

struct Cancel(Arc<OnceLock<InterruptHandle>>);

impl Drop for Cancel {
    fn drop(&mut self) {
        if let Some(handle) = self.0.get() {
            handle.interrupt();
        }
    }
}

impl Download {
    fn send(&mut self, chunk: Vec<u8>) -> bool {
        let bytes = match self.chunks.try_send(chunk.into()) {
            Ok(()) => return true,
            Err(TrySendError::Closed(_)) => return false,
            Err(TrySendError::Full(bytes)) => bytes,
        };
        // A slow reader must not pin the WAL indefinitely. Bound the total
        // time spent waiting for space over the entire transfer.
        if self.wait.is_zero() {
            return false;
        }
        let start = Instant::now();
        let sent = tokio::runtime::Handle::current()
            .block_on(async { timeout(self.wait, self.chunks.send(bytes)).await });
        self.wait = self.wait.saturating_sub(start.elapsed());
        matches!(sent, Ok(Ok(())))
    }
}

/// The last fragment is returned by the worker itself. Even if the channel
/// fills up, the worker can finish the JSON document and release its snapshot.
pub async fn stream(
    f: impl FnOnce(&mut Download) -> Result<Vec<u8>> + Send + 'static,
) -> Result<Body> {
    let (chunks, mut receiver) = mpsc::channel(4);
    let cancel = Cancel(Arc::default());
    let mut sink = Download {
        chunks,
        interrupt: cancel.0.clone(),
        wait: Duration::from_secs(5),
    };
    let task = tokio::task::spawn_blocking(move || f(&mut sink));
    // Validate the request and perform the initial read before sending HTTP 200.
    let Some(first) = receiver.recv().await else {
        return Ok(Body::from(task.await??));
    };
    let initial = once(async move { Ok::<_, anyhow::Error>(first) });
    let chunks = unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|bytes| (Ok(bytes), receiver))
    });
    let last = once(async move {
        let _cancel = cancel;
        Ok(Bytes::from(task.await??))
    });
    Ok(Body::from_stream(initial.chain(chunks).chain(last)))
}

impl Map<'_> {
    pub fn download(
        self,
        filters: Filters,
        now: f64,
        stale: f64,
        zone: &str,
        sink: &mut Download,
    ) -> Result<Vec<u8>> {
        let filters = filters.at_snapshot(now);
        ensure!(filters.download, bad());
        // Never install this handle on the shared writer connection.
        let _ = sink.interrupt.set(self.db.get_interrupt_handle());
        if sink.chunks.is_closed() {
            return Ok(Vec::new());
        }
        let (since, until) = (filters.since, filters.until);
        let mut chunk = serde_json::to_vec(&json!({
            "since":since,"until":until,"server_time":now,"recorded_since":self.since()?,"timezone":zone
        }))?;
        chunk.pop();
        chunk.extend_from_slice(br#","items":["#);
        filters.query(self, now, stale, Report::Events, |names, mut cursor| {
            let mut sent = 0;
            let mut count = 0;
            let mut batch = Vec::with_capacity(BATCH);
            let truncated = 'batches: loop {
                if sink.chunks.is_closed() {
                    return Ok(Vec::new());
                }
                batch.clear();
                while batch.len() < BATCH {
                    let Some(row) = cursor.next()? else {
                        break;
                    };
                    if count + batch.len() >= MAX_ROWS {
                        break 'batches true;
                    }
                    batch.push(row_json(row, names)?);
                }
                if batch.is_empty() {
                    break false;
                }
                if !self.details(&mut batch, since, until, now)? {
                    break true;
                }
                for item in &batch {
                    let previous = chunk.len();
                    if count > 0 {
                        chunk.push(b',');
                    }
                    serde_json::to_writer(&mut chunk, item)?;
                    if sent + chunk.len() + TRUNCATED.len() > crate::model::MAX_BODY {
                        chunk.truncate(previous);
                        break 'batches true;
                    }
                    count += 1;
                    if chunk.len() >= CHUNK {
                        sent += chunk.len();
                        if !sink.send(std::mem::take(&mut chunk)) {
                            break 'batches true;
                        }
                    }
                }
            };
            chunk.extend_from_slice(if truncated { TRUNCATED } else { b"]}" });
            Ok(chunk)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{api::Query, history::tests::fixture};
    use serde_json::Value;

    fn samples() -> Result<rusqlite::Connection> {
        let db = fixture()?;
        db.execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<560)
            INSERT INTO history(node_id,node_name,target,status,started_at,last_at,ended_at)
            SELECT i,'Node','a.test','up',10,20,30 FROM n",
        )?;
        Ok(db)
    }

    #[tokio::test]
    async fn streamed_exports_match_the_page_rows_and_metadata() -> Result<()> {
        let db = samples()?;
        let query = Query::parse("since=15&until=25&download=true");
        let map = Map { db: &db, id: 1 };
        let page = Query::parse("since=15&until=25&limit=500");
        let expected = map.history(Filters::new(&page, 40., false)?, 40., 45.)?;
        let body = stream(move |sink| {
            (Map { db: &db, id: 1 }).download(
                Filters::new(&query, 40., false)?,
                40.,
                45.,
                "UTC",
                sink,
            )
        })
        .await?;
        let bytes = axum::body::to_bytes(body, crate::model::MAX_BODY).await?;
        assert!(bytes.len() > 2 * CHUNK);
        let result = serde_json::from_slice::<Value>(&bytes)?;
        for key in ["since", "until", "server_time", "recorded_since"] {
            assert_eq!(result[key], expected[key]);
        }
        let items = result["items"].as_array().unwrap();
        assert_eq!(items.len(), 560);
        assert_eq!(&items[..500], expected["items"].as_array().unwrap());
        let error = stream(|_| Err(bad())).await.unwrap_err();
        assert_eq!(crate::api::status(&error), Some(422));
        Ok(())
    }

    #[test]
    fn full_channel_finishes_on_a_record_boundary_without_holding_the_snapshot() -> Result<()> {
        let db = samples()?;
        let (chunks, mut receiver) = mpsc::channel(1);
        let mut sink = Download {
            chunks,
            wait: Duration::ZERO,
            interrupt: Arc::default(),
        };
        let query = Query::parse("since=15&until=25&download=true");
        let tail = (Map { db: &db, id: 1 }).download(
            Filters::new(&query, 40., false)?,
            40.,
            45.,
            "UTC",
            &mut sink,
        )?;
        drop(db);
        let mut received = receiver.try_recv()?.to_vec();
        received.extend(tail);
        let value: Value = serde_json::from_slice(&received)?;
        assert_eq!(value["truncated"], true);
        assert!((1..560).contains(&value["items"].as_array().unwrap().len()));
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_request_closes_the_producer_without_waiting_for_more_chunks() -> Result<()> {
        let (release, start) = std::sync::mpsc::channel();
        let (finished, observed) = tokio::sync::oneshot::channel();
        let body = stream(move |sink| {
            assert!(sink.send(b"[".to_vec()));
            start.recv()?;
            finished.send(sink.chunks.is_closed()).unwrap();
            Ok(b"]".to_vec())
        })
        .await?;
        drop(body);
        release.send(())?;
        assert!(observed.await?);
        Ok(())
    }
}
