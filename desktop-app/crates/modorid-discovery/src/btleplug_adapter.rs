//! Optional `btleplug`-backed BLE central scanner (`--features btleplug-scanner`).
//!
//! Strictly discards peripheral MAC addresses, `PeripheralId`, local names, and manufacturer
//! data before emitting [`BleAdvertisement`] (`CON-02`).

use std::pin::Pin;

use btleplug::api::{Central, CentralEvent, Manager as _, ScanFilter};
use btleplug::platform::{Adapter, Manager};
use futures::Stream;
use modorid_transport::BoxFuture;
use uuid::Uuid;

use crate::beacon::BLE_TOKEN_LEN;
use crate::error::DiscoveryError;
use crate::scanner::{BleAdvertisement, BleScanner};

/// Canonical 128-bit Modorid BLE Service UUID (`6d6f646f-7269-6431-8000-00805f9b34fb`).
pub const MODORID_SERVICE_UUID: Uuid = Uuid::from_bytes([
    0x6d, 0x6f, 0x64, 0x6f, 0x72, 0x69, 0x64, 0x31, 0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb,
]);

type EventStream = Pin<Box<dyn Stream<Item = CentralEvent> + Send>>;

/// Real hardware BLE central adapter wrapping `btleplug::platform::Adapter`.
pub struct BtleplugScanner {
    adapter: Adapter,
    events: Option<EventStream>,
}

impl BtleplugScanner {
    /// Initializes a scanner on the first available system Bluetooth LE adapter.
    pub async fn new() -> Result<Self, DiscoveryError> {
        let manager = Manager::new()
            .await
            .map_err(|err| DiscoveryError::ScannerError(format!("manager init failed: {err}")))?;
        let adapters = manager
            .adapters()
            .await
            .map_err(|err| DiscoveryError::ScannerError(format!("adapter enum failed: {err}")))?;
        let adapter = adapters.into_iter().next().ok_or_else(|| {
            DiscoveryError::ScannerError("no Bluetooth LE adapter found".to_owned())
        })?;
        Ok(Self {
            adapter,
            events: None,
        })
    }
}

impl BleScanner for BtleplugScanner {
    fn start_scan(&mut self) -> BoxFuture<'_, Result<(), DiscoveryError>> {
        Box::pin(async move {
            let events = self.adapter.events().await.map_err(|err| {
                DiscoveryError::ScannerError(format!("event stream failed: {err}"))
            })?;
            let filter = ScanFilter {
                services: vec![MODORID_SERVICE_UUID],
            };
            self.adapter
                .start_scan(filter)
                .await
                .map_err(|err| DiscoveryError::ScannerError(format!("start_scan failed: {err}")))?;
            self.events = Some(events);
            Ok(())
        })
    }

    fn next_advertisement(
        &mut self,
    ) -> BoxFuture<'_, Result<Option<BleAdvertisement>, DiscoveryError>> {
        Box::pin(async move {
            let Some(stream) = self.events.as_mut() else {
                return Err(DiscoveryError::ScannerError(
                    "scanner event stream not started".to_owned(),
                ));
            };
            loop {
                let event = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await;

                match event {
                    Some(CentralEvent::ServiceDataAdvertisement { service_data, .. }) => {
                        if let Some(payload) = service_data.get(&MODORID_SERVICE_UUID) {
                            if let Ok(token) = <[u8; BLE_TOKEN_LEN]>::try_from(payload.as_slice()) {
                                return Ok(Some(BleAdvertisement::new(token, None)));
                            }
                        }
                    }
                    Some(_) => continue,
                    None => return Ok(None),
                }
            }
        })
    }

    fn stop_scan(&mut self) -> BoxFuture<'_, Result<(), DiscoveryError>> {
        Box::pin(async move {
            self.events = None;
            self.adapter
                .stop_scan()
                .await
                .map_err(|err| DiscoveryError::ScannerError(format!("stop_scan failed: {err}")))
        })
    }
}
