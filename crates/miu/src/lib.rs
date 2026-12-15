#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
//! Miu v2 without I/O: frames, padding schemes, the PSK-derived and per-lane
//! schemes, and small-record shaping. The wire format is the one FlMeow's
//! mihomo fork speaks (`transport/miu`, tag `v0.6.2-flmeow.1`).

mod derive;
mod frame;
mod lane;
mod padding;
mod scan;
mod smallrec;
mod smallrec_table;

pub use derive::{Error, derive_lane_scheme, derive_scheme, psk_token};
pub use frame::{
    FRAME_HEAD, Frame, Kind, MAX_BATCH, MAX_DATA, MAX_SEG, RAW_MIN, SNIFF_LIMIT, append_data,
    append_frame, kv_int, parse_kv, split_frame,
};
pub use lane::{DecodeError, Decoder, Event, LaneWriter, settings_text};
pub use padding::{DEFAULT_SCHEME, Scheme, Size};
pub use scan::{RecScan, StreamTlsState, is_tls13_server_hello};
pub use smallrec::{RECORD_OVERHEAD, SMALL_LIMIT, Side, pad_small};
