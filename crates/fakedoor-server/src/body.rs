//! Receives request bodies within limits on their size, their time, and the
//! memory that all of them take.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use fakedoor_graph::Room;
use http_body_util::BodyExt;
use tokio::time::timeout;

use crate::memory::{Memory, SMALL_BYTES, Share};

/// The memory of all bodies together that are not small.
const KEPT_BYTES: usize = 64 * 1024 * 1024;

/// How much of a body the server still reads after the limit, and for how long.
/// A client that writes its whole request first would otherwise find the
/// connection closed and miss the answer.
const DISCARDED_BYTES: usize = 64 * 1024 * 1024;
const DISCARD_TIME: Duration = Duration::from_secs(5);
/// A client whose body did not arrive in time counts as still sending if more
/// arrives within this time.
const LONGEST_PAUSE: Duration = Duration::from_secs(1);

/// Why a request body could not be read.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BodyError {
    TooLarge,
    TimedOut,
    /// Other bodies take the memory that the body needs.
    NoMemory,
    /// The client closed the connection or broke the HTTP framing.
    Interrupted,
}

/// What is known about a body before it is read.
#[derive(Clone, Copy)]
pub(crate) struct Wanted {
    /// The largest size in bytes.
    pub(crate) limit: usize,
    /// Whether a handler may use the body.
    pub(crate) is_used: bool,
    /// Whether the client waits until the server asks for the body.
    pub(crate) client_waits: bool,
}

/// What the server received of a body.
#[derive(Clone, Default)]
pub(crate) struct Received {
    /// The body, or nothing if no handler uses it.
    pub(crate) kept: Bytes,
    /// Whether the client sent any byte of a body.
    pub(crate) has_content: bool,
    /// The share of the memory for bodies, which is free again after the last
    /// clone of this value.
    _share: Option<Arc<Share>>,
}

/// Reads the bodies of all requests.
pub(crate) struct BodyReader {
    time: Duration,
    memory: Memory,
}

impl BodyReader {
    /// Creates a reader that waits at most `time` for each body. A body of
    /// `largest` bytes always fits into its memory.
    pub(crate) fn new(time: Duration, largest: usize) -> Self {
        Self {
            time,
            memory: Memory::new(KEPT_BYTES.max(largest)),
        }
    }

    /// Reads a body, and keeps it if a handler uses it.
    pub(crate) async fn read(&self, mut body: Body, wanted: Wanted) -> Result<Received, BodyError> {
        let announced = body.size_hint();
        let size = |bytes: u64| usize::try_from(bytes).unwrap_or(usize::MAX);
        if size(announced.lower()) > wanted.limit {
            if !wanted.client_waits {
                discard(&mut body).await;
            }
            return Err(BodyError::TooLarge);
        }
        let largest = announced
            .upper()
            .map_or(wanted.limit, |bytes| size(bytes).min(wanted.limit));
        let read = async {
            if wanted.is_used {
                let (kept, share) = self.keep(&mut body, largest).await?;
                Ok(Received {
                    has_content: !kept.is_empty(),
                    kept: Bytes::from(kept),
                    _share: Some(Arc::new(share)),
                })
            } else {
                let length = receive(&mut body, wanted.limit, |_| Ok(())).await?;
                Ok(Received {
                    has_content: length > 0,
                    ..Received::default()
                })
            }
        };
        let received = timeout(self.time, read)
            .await
            .unwrap_or(Err(BodyError::TimedOut));
        match received {
            Err(BodyError::TooLarge | BodyError::NoMemory) => discard(&mut body).await,
            Err(BodyError::TimedOut) => {
                let next = timeout(LONGEST_PAUSE, body.frame()).await;
                if matches!(next, Ok(Some(Ok(_)))) {
                    discard(&mut body).await;
                }
            }
            Ok(_) | Err(BodyError::Interrupted) => {}
        }
        received
    }

    /// Receives a body of at most `limit` bytes, and takes memory for it only as its bytes arrive.
    async fn keep(&self, body: &mut Body, limit: usize) -> Result<(Vec<u8>, Share), BodyError> {
        let mut kept = Vec::new();
        let mut share = Share::default();
        receive(body, limit, |data| {
            let length = kept.len().saturating_add(data.len());
            if length > kept.capacity() {
                let doubled = length.next_power_of_two();
                let capacity = doubled.max(SMALL_BYTES).min(limit);
                if self.memory.cover(&mut share, capacity) != Room::Reserved {
                    return Err(BodyError::NoMemory);
                }
                kept.try_reserve_exact(capacity.saturating_sub(kept.len()))
                    .ok()
                    .ok_or(BodyError::NoMemory)?;
            }
            kept.extend_from_slice(data);
            Ok(())
        })
        .await?;
        Ok((kept, share))
    }
}

/// Receives a body of at most `limit` bytes, hands each part to `take`, and
/// returns the length.
async fn receive(
    body: &mut Body,
    limit: usize,
    mut take: impl FnMut(&[u8]) -> Result<(), BodyError>,
) -> Result<usize, BodyError> {
    let mut left = limit;
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            return Err(BodyError::Interrupted);
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        left = left.checked_sub(data.len()).ok_or(BodyError::TooLarge)?;
        take(&data)?;
    }
    Ok(limit.saturating_sub(left))
}

/// Reads on after the server refused a body, within limits.
async fn discard(body: &mut Body) {
    drop(timeout(DISCARD_TIME, receive(body, DISCARDED_BYTES, |_| Ok(()))).await);
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::body::Body;

    use super::{BodyError, BodyReader, KEPT_BYTES, Received, Wanted};
    use crate::memory::{Memory, SMALL_BYTES};

    #[tokio::test]
    async fn large_body_that_a_handler_uses_holds_its_memory_until_it_is_dropped() {
        let reader = BodyReader {
            time: Duration::from_secs(30),
            memory: Memory::new(3 * SMALL_BYTES),
        };
        let read = async |length, is_used| {
            let wanted = Wanted {
                limit: 4 * SMALL_BYTES,
                is_used,
                client_waits: false,
            };
            reader.read(Body::from(vec![b'a'; length]), wanted).await
        };
        let sizes = |body: Received| (body.kept.len(), body.has_content);
        let first = read(2 * SMALL_BYTES, true).await.expect("there is memory");
        let second = read(2 * SMALL_BYTES, true).await;
        assert!(matches!(second, Err(BodyError::NoMemory)));
        for (length, is_used, expected) in [
            (SMALL_BYTES, true, (SMALL_BYTES, true)),
            (2 * SMALL_BYTES, false, (0, true)),
            (0, false, (0, false)),
        ] {
            let body = read(length, is_used).await;
            assert!(body.is_ok_and(|body| sizes(body) == expected), "{length}");
        }
        assert_eq!(sizes(first), (2 * SMALL_BYTES, true));
        assert!(read(2 * SMALL_BYTES, true).await.is_ok());
    }

    #[tokio::test]
    async fn memory_has_room_for_the_largest_body() {
        for (largest, length) in [(0, KEPT_BYTES), (KEPT_BYTES + 1, KEPT_BYTES + 1)] {
            let reader = BodyReader::new(Duration::from_secs(30), largest);
            let wanted = Wanted {
                limit: length,
                is_used: true,
                client_waits: false,
            };
            let body = reader.read(Body::from(vec![b'a'; length]), wanted).await;
            assert!(body.is_ok_and(|body| body.kept.len() == length));
        }
    }
}
