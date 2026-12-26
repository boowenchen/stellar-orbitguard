use soroban_sdk::{contracttype, Bytes, Env};

pub const NUM_BUCKETS: usize = 25;
pub const BUCKET_SECONDS: u64 = 3_600;
pub const WINDOW_BYTES_LEN: usize = NUM_BUCKETS * 16; // 25 * i128 (big-endian) = 400 bytes

/// Fixed-size 25-slot ring buffer stored under a single Persistent key (`DataKey::Window`).
///
/// Design properties (zero linear-weighting approximation):
/// - Strict 24-hour cap: sums ALL 25 hourly buckets at full weight.
///   Any two transactions within 86,400 seconds fall into at most 25 consecutive
///   hourly slots, so total spend in ANY sliding 24h span is strictly `<= daily_limit`
///   (immune to the 1.999x boundary-clustering exploit of linear-weighted counters).
/// - Strict 1-hour burst cap: sums `current_bucket + previous_bucket` at full weight,
///   so any sliding 3,600s span is strictly `<= hourly_limit`.
/// - Dust-DoS immune: fixed 400-byte state regardless of transaction count.
/// - Zero footprint drift: single fixed storage key pre-allocated in `__constructor`.
/// - Timestamp-regression safe: `slot = max(now_slot, head_slot)`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowState {
    pub head_slot: u64,
    pub buckets: Bytes,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WindowError {
    InvalidAmount,
    ExceedsHourlyLimit,
    ExceedsDailyLimit,
    Overflow,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WindowModel {
    pub head_slot: u64,
    pub buckets: [i128; NUM_BUCKETS],
}

impl WindowModel {
    pub fn empty(now_ts: u64) -> Self {
        Self {
            head_slot: now_ts / BUCKET_SECONDS,
            buckets: [0i128; NUM_BUCKETS],
        }
    }

    pub fn from_bytes(head_slot: u64, raw: &[u8; WINDOW_BYTES_LEN]) -> Self {
        let mut buckets = [0i128; NUM_BUCKETS];
        for i in 0..NUM_BUCKETS {
            let mut buf = [0u8; 16];
            buf.copy_from_slice(&raw[i * 16..(i + 1) * 16]);
            buckets[i] = i128::from_be_bytes(buf);
        }
        Self { head_slot, buckets }
    }

    #[allow(clippy::wrong_self_convention)]
    pub fn to_bytes(&self) -> [u8; WINDOW_BYTES_LEN] {
        let mut raw = [0u8; WINDOW_BYTES_LEN];
        for i in 0..NUM_BUCKETS {
            raw[i * 16..(i + 1) * 16].copy_from_slice(&self.buckets[i].to_be_bytes());
        }
        raw
    }

    /// Advance the ring buffer to `max(now_ts / 3600, head_slot)` and clear expired buckets.
    pub fn advance(&mut self, now_ts: u64) {
        let now_slot = now_ts / BUCKET_SECONDS;
        if now_slot <= self.head_slot {
            return;
        }
        let delta = now_slot - self.head_slot;
        if delta >= NUM_BUCKETS as u64 {
            self.buckets = [0i128; NUM_BUCKETS];
        } else {
            for step in 1..=delta {
                let idx = ((self.head_slot + step) % NUM_BUCKETS as u64) as usize;
                self.buckets[idx] = 0;
            }
        }
        self.head_slot = now_slot;
    }

    /// Return `(spent_1h, spent_24h)` after advancing to `now_ts` (pure read helper).
    pub fn current_usage(&self, now_ts: u64) -> Result<(i128, i128), WindowError> {
        let mut copy = *self;
        copy.advance(now_ts);
        let cur_idx = (copy.head_slot % NUM_BUCKETS as u64) as usize;
        let prev_idx = ((copy.head_slot + (NUM_BUCKETS as u64 - 1)) % NUM_BUCKETS as u64) as usize;
        let spent_1h = copy.buckets[cur_idx]
            .checked_add(copy.buckets[prev_idx])
            .ok_or(WindowError::Overflow)?;
        let mut spent_24h: i128 = 0;
        for v in copy.buckets.iter() {
            spent_24h = spent_24h.checked_add(*v).ok_or(WindowError::Overflow)?;
        }
        Ok((spent_1h, spent_24h))
    }

    /// Advance window, verify strict 1h and 24h limits, and record `amount` in current slot.
    pub fn check_and_record(
        &mut self,
        now_ts: u64,
        amount: i128,
        hourly_limit: i128,
        daily_limit: i128,
    ) -> Result<(i128, i128), WindowError> {
        if amount <= 0 {
            return Err(WindowError::InvalidAmount);
        }
        self.advance(now_ts);
        let cur_idx = (self.head_slot % NUM_BUCKETS as u64) as usize;
        let prev_idx = ((self.head_slot + (NUM_BUCKETS as u64 - 1)) % NUM_BUCKETS as u64) as usize;

        let spent_1h = self.buckets[cur_idx]
            .checked_add(self.buckets[prev_idx])
            .ok_or(WindowError::Overflow)?;
        let new_1h = spent_1h.checked_add(amount).ok_or(WindowError::Overflow)?;
        if new_1h > hourly_limit {
            return Err(WindowError::ExceedsHourlyLimit);
        }

        let mut spent_24h: i128 = 0;
        for v in self.buckets.iter() {
            spent_24h = spent_24h.checked_add(*v).ok_or(WindowError::Overflow)?;
        }
        let new_24h = spent_24h.checked_add(amount).ok_or(WindowError::Overflow)?;
        if new_24h > daily_limit {
            return Err(WindowError::ExceedsDailyLimit);
        }

        self.buckets[cur_idx] = self.buckets[cur_idx]
            .checked_add(amount)
            .ok_or(WindowError::Overflow)?;
        Ok((new_1h, new_24h))
    }
}

pub fn empty_window_state(env: &Env, now_ts: u64) -> WindowState {
    let model = WindowModel::empty(now_ts);
    let raw = model.to_bytes();
    WindowState {
        head_slot: model.head_slot,
        buckets: Bytes::from_slice(env, &raw),
    }
}

pub fn decode_window_state(state: &WindowState) -> WindowModel {
    let mut raw = [0u8; WINDOW_BYTES_LEN];
    state.buckets.copy_into_slice(&mut raw);
    WindowModel::from_bytes(state.head_slot, &raw)
}

pub fn encode_window_state(env: &Env, model: &WindowModel) -> WindowState {
    let raw = model.to_bytes();
    WindowState {
        head_slot: model.head_slot,
        buckets: Bytes::from_slice(env, &raw),
    }
}
