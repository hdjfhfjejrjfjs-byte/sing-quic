use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{BbrConfig, Controller, ControllerFactory, CubicConfig, NewRenoConfig};

pub const MBPS_TO_BPS: u64 = 125_000;
pub const MIN_SPEED_BPS: u64 = 16_384;

const PKT_INFO_SLOT_COUNT: usize = 5;
const MIN_SAMPLE_COUNT: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const CONGESTION_WINDOW_MULTIPLIER: f64 = 2.0;
const MIN_BRUTAL_WINDOW: u64 = 10_240;

#[derive(Clone, Copy, Debug, Default)]
struct PktInfoSlot {
    sec_offset: u64,
    initialized: bool,
    ack_count: u64,
    loss_count: u64,
}

#[derive(Clone, Debug)]
struct BrutalCore {
    epoch: Instant,
    mtu: u64,
    smoothed_rtt: Duration,
    slots: [PktInfoSlot; PKT_INFO_SLOT_COUNT],
    ack_rate: f64,
}

impl BrutalCore {
    fn new(now: Instant, current_mtu: u16) -> Self {
        Self {
            epoch: now,
            mtu: u64::from(current_mtu).max(1200),
            smoothed_rtt: Duration::ZERO,
            slots: [PktInfoSlot::default(); PKT_INFO_SLOT_COUNT],
            ack_rate: 1.0,
        }
    }

    fn sec_offset(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_secs()
    }

    fn record_sample(&mut self, now: Instant, acks: u64, losses: u64) {
        let cur = self.sec_offset(now);
        let idx = (cur as usize) % PKT_INFO_SLOT_COUNT;
        if self.slots[idx].initialized && self.slots[idx].sec_offset == cur {
            self.slots[idx].ack_count = self.slots[idx].ack_count.saturating_add(acks);
            self.slots[idx].loss_count = self.slots[idx].loss_count.saturating_add(losses);
        } else {
            self.slots[idx] = PktInfoSlot {
                sec_offset: cur,
                initialized: true,
                ack_count: acks,
                loss_count: losses,
            };
        }
        self.recompute_ack_rate(cur);
    }

    fn recompute_ack_rate(&mut self, cur: u64) {
        let min_sec = cur.saturating_sub(PKT_INFO_SLOT_COUNT as u64);
        let mut ack_total = 0u64;
        let mut loss_total = 0u64;
        for slot in &self.slots {
            if slot.initialized && slot.sec_offset >= min_sec {
                ack_total = ack_total.saturating_add(slot.ack_count);
                loss_total = loss_total.saturating_add(slot.loss_count);
            }
        }
        let samples = ack_total.saturating_add(loss_total);
        if samples < MIN_SAMPLE_COUNT {
            self.ack_rate = 1.0;
            return;
        }
        let rate = (ack_total as f64) / (samples as f64);
        self.ack_rate = rate.max(MIN_ACK_RATE);
    }

    fn window_for_bps(&self, bps: u64) -> u64 {
        if self.smoothed_rtt.is_zero() {
            return MIN_BRUTAL_WINDOW.max(self.mtu * 8);
        }
        let raw = (bps as f64) * self.smoothed_rtt.as_secs_f64() * CONGESTION_WINDOW_MULTIPLIER
            / self.ack_rate;
        (raw as u64).max(MIN_BRUTAL_WINDOW).max(self.mtu * 2)
    }
}

/// Shared handle allowing Hysteria v1 / v2 handshakes to switch a live QUIC connection
/// from BBR to Brutal at the negotiated send rate (`bps > 0`).
#[derive(Clone, Debug, Default)]
pub struct BrutalRateHandle {
    bps: Arc<AtomicU64>,
}

impl BrutalRateHandle {
    pub fn new(initial_bps: u64) -> Self {
        Self {
            bps: Arc::new(AtomicU64::new(initial_bps)),
        }
    }

    pub fn set_bps(&self, bps: u64) {
        self.bps.store(bps, Ordering::Release);
    }

    pub fn bps(&self) -> u64 {
        self.bps.load(Ordering::Acquire)
    }
}

/// Congestion controller factory starting in BBR (when `bps == 0`) and switching dynamically
/// to Hysteria Brutal (`window = 2 * bps * rtt / ack_rate`) whenever `rate_handle.bps() > 0`.
#[derive(Clone, Debug)]
pub struct SwitchableBrutalFactory {
    rate: BrutalRateHandle,
}

impl SwitchableBrutalFactory {
    pub fn new(rate: BrutalRateHandle) -> Arc<Self> {
        Arc::new(Self { rate })
    }
}

impl ControllerFactory for SwitchableBrutalFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let bbr_factory = Arc::new(BbrConfig::default());
        Box::new(SwitchableBrutalController {
            rate: self.rate.clone(),
            brutal: BrutalCore::new(now, current_mtu),
            bbr: bbr_factory.build(now, current_mtu),
        })
    }
}

struct SwitchableBrutalController {
    rate: BrutalRateHandle,
    brutal: BrutalCore,
    bbr: Box<dyn Controller>,
}

impl Controller for SwitchableBrutalController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.bbr.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.brutal.smoothed_rtt = rtt.get();
        self.brutal.record_sample(now, 1, 0);
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.bbr
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let lost_pkts = lost_bytes.div_ceil(self.brutal.mtu).max(1);
        self.brutal.record_sample(now, 0, lost_pkts);
        self.bbr
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.brutal.mtu = u64::from(new_mtu).max(1200);
        self.bbr.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let bps = self.rate.bps();
        if bps > 0 {
            self.brutal.window_for_bps(bps)
        } else {
            self.bbr.window()
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: self.rate.clone(),
            brutal: self.brutal.clone(),
            bbr: self.bbr.clone_box(),
        })
    }

    fn initial_window(&self) -> u64 {
        let bps = self.rate.bps();
        if bps > 0 {
            self.brutal.window_for_bps(bps)
        } else {
            self.bbr.initial_window()
        }
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Named congestion control algorithms supported by TUIC v5 (`tuic/congestion.go` parity).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CongestionName {
    #[default]
    Cubic,
    Bbr,
    NewReno,
}

impl CongestionName {
    pub fn parse(name: &str) -> std::io::Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "cubic" => Ok(Self::Cubic),
            "bbr" => Ok(Self::Bbr),
            "new_reno" | "newreno" => Ok(Self::NewReno),
            other => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unknown congestion control algorithm: {other}"),
            )),
        }
    }

    pub fn apply(self, transport: &mut quinn::TransportConfig) {
        match self {
            Self::Cubic => {
                transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
            }
            Self::Bbr => {
                transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
            }
            Self::NewReno => {
                transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
            }
        }
    }
}
