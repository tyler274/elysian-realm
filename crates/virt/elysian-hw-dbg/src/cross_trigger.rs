//! Ultra96-V2 (`Zynq UltraScale+ ZU3EG`) ARM CoreSight CTI <-> PL ILA
//! bidirectional cross-trigger matrix with one-shot loop breaking (`DAB-1451`).

/// Number of hardware cross-trigger channels on the CoreSight CTI bridge.
pub const MAX_CTI_CHANNELS: u8 = 4;

/// Endpoint participating in a cross-trigger route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TriggerEndpoint {
    /// ARM Cortex-A53 CoreSight Debug/CTI subsystem (PS domain).
    ArmCoreSight = 0,
    /// FPGA Programmable Logic Integrated Logic Analyzer (PL domain).
    PlIla = 1,
}

/// One directed cross-trigger route binding source -> destination on `channel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossTriggerRoute {
    /// Hardware CTI channel index (`0..MAX_CTI_CHANNELS`).
    pub channel: u8,
    /// Source trigger domain.
    pub source: TriggerEndpoint,
    /// Destination trigger domain (must differ from `source`).
    pub dest: TriggerEndpoint,
    /// `true` once route is enabled.
    pub enabled: bool,
}

/// Bidirectional PS<->PL cross-trigger matrix preventing infinite feedback loops.
#[derive(Clone, Debug)]
pub struct CrossTriggerMatrix {
    routes: [Option<CrossTriggerRoute>; MAX_CTI_CHANNELS as usize],
    latched_in_flight: [bool; MAX_CTI_CHANNELS as usize],
}

impl Default for CrossTriggerMatrix {
    fn default() -> Self {
        Self::new()
    }
}

impl CrossTriggerMatrix {
    /// Creates an empty cross-trigger matrix with all channels disabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            routes: [None; MAX_CTI_CHANNELS as usize],
            latched_in_flight: [false; MAX_CTI_CHANNELS as usize],
        }
    }

    /// Configures one directed route, rejecting invalid channels or self-loops.
    pub fn configure_route(&mut self, route: CrossTriggerRoute) -> bool {
        if route.channel >= MAX_CTI_CHANNELS || route.source == route.dest {
            return false;
        }
        self.routes[route.channel as usize] = Some(route);
        self.latched_in_flight[route.channel as usize] = false;
        true
    }

    /// Fires a trigger event from `origin` on `channel`.
    ///
    /// Returns `Some(dest)` strictly once per armed pulse, preventing CTI<->ILA
    /// feedback storms until [`Self::acknowledge`] clears the channel.
    pub fn fire(&mut self, channel: u8, origin: TriggerEndpoint) -> Option<TriggerEndpoint> {
        let idx = channel as usize;
        if channel >= MAX_CTI_CHANNELS || self.latched_in_flight[idx] {
            return None;
        }
        let route = self.routes[idx]?;
        if !route.enabled || route.source != origin {
            return None;
        }
        self.latched_in_flight[idx] = true;
        Some(route.dest)
    }

    /// Acknowledges a delivered trigger pulse, re-arming `channel`.
    pub fn acknowledge(&mut self, channel: u8) -> bool {
        if channel >= MAX_CTI_CHANNELS {
            return false;
        }
        self.latched_in_flight[channel as usize] = false;
        true
    }
}
