//! H.264 Annex-B NAL unit parser and SPS/PPS parameter set cache.

/// H.264 NAL unit type extracted from `header & 0x1F`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NalUnitType {
    /// Coded slice of a non-IDR picture (type 1).
    NonIdrSlice,
    /// Coded slice of an IDR picture (type 5).
    IdrSlice,
    /// Supplemental enhancement information (type 6).
    Sei,
    /// Sequence parameter set (type 7).
    Sps,
    /// Picture parameter set (type 8).
    Pps,
    /// Access unit delimiter (type 9).
    Aud,
    /// Any other NAL unit type code.
    Other(u8),
}

impl NalUnitType {
    /// Parses a NAL unit type from the first byte of a NAL unit (`header & 0x1F`).
    pub fn from_header(header: u8) -> Self {
        match header & 0x1F {
            1 => Self::NonIdrSlice,
            5 => Self::IdrSlice,
            6 => Self::Sei,
            7 => Self::Sps,
            8 => Self::Pps,
            9 => Self::Aud,
            other => Self::Other(other),
        }
    }

    /// Returns the 5-bit NAL unit type code.
    pub fn code(self) -> u8 {
        match self {
            Self::NonIdrSlice => 1,
            Self::IdrSlice => 5,
            Self::Sei => 6,
            Self::Sps => 7,
            Self::Pps => 8,
            Self::Aud => 9,
            Self::Other(code) => code,
        }
    }
}

/// Borrowed H.264 NAL unit excluding its Annex-B start code prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NalUnit<'a> {
    pub nal_type: NalUnitType,
    pub raw: &'a [u8],
}

/// Finds the next 4-byte (`00 00 00 01`) or 3-byte (`00 00 01`) Annex-B start code.
///
/// Checks the 4-byte pattern first so a preceding NAL unit does not retain a stray trailing zero.
fn find_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if i + 4 <= data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                return Some((i, 4));
            }
            if data[i + 2] == 1 {
                return Some((i, 3));
            }
        }
        i += 1;
    }
    None
}

/// Splits an Annex-B H.264 byte stream into non-empty NAL units without start codes.
///
/// Handles mixed 3-byte and 4-byte start codes, consecutive start codes, and truncated/malformed
/// slices without panicking. Data without any start code yields an empty vector.
pub fn split_annex_b(data: &[u8]) -> Vec<NalUnit<'_>> {
    let mut units = Vec::new();
    let Some((first_pos, first_len)) = find_start_code(data, 0) else {
        return units;
    };

    let mut nal_start = first_pos + first_len;
    while let Some((next_pos, next_len)) = find_start_code(data, nal_start) {
        if next_pos > nal_start {
            let raw = &data[nal_start..next_pos];
            units.push(NalUnit {
                nal_type: NalUnitType::from_header(raw[0]),
                raw,
            });
        }
        nal_start = next_pos + next_len;
    }

    if nal_start < data.len() {
        let raw = &data[nal_start..];
        units.push(NalUnit {
            nal_type: NalUnitType::from_header(raw[0]),
            raw,
        });
    }

    units
}

/// Tracks the most recent H.264 SPS and PPS parameter sets observed in Annex-B payloads.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SpsPpsCache {
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
}

impl SpsPpsCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when both SPS and PPS parameter sets are cached.
    pub fn is_ready(&self) -> bool {
        self.sps.is_some() && self.pps.is_some()
    }

    /// Returns the cached raw SPS NAL unit (without start code), if any.
    pub fn sps(&self) -> Option<&[u8]> {
        self.sps.as_deref()
    }

    /// Returns the cached raw PPS NAL unit (without start code), if any.
    pub fn pps(&self) -> Option<&[u8]> {
        self.pps.as_deref()
    }

    /// Clears cached parameter sets.
    pub fn clear(&mut self) {
        self.sps = None;
        self.pps = None;
    }

    /// Scans `data` for SPS/PPS NAL units and updates the cache.
    ///
    /// Returns `true` if either cached SPS or PPS changed.
    pub fn update_from_annex_b(&mut self, data: &[u8]) -> bool {
        let mut changed = false;
        for unit in split_annex_b(data) {
            match unit.nal_type {
                NalUnitType::Sps if self.sps.as_deref() != Some(unit.raw) => {
                    self.sps = Some(unit.raw.to_vec());
                    changed = true;
                }
                NalUnitType::Pps if self.pps.as_deref() != Some(unit.raw) => {
                    self.pps = Some(unit.raw.to_vec());
                    changed = true;
                }
                _ => {}
            }
        }
        changed
    }

    /// Returns `true` if `data` contains at least one IDR slice NAL unit.
    pub fn contains_idr(data: &[u8]) -> bool {
        split_annex_b(data)
            .into_iter()
            .any(|unit| unit.nal_type == NalUnitType::IdrSlice)
    }

    /// Emits `[0, 0, 0, 1] + sps + [0, 0, 0, 1] + pps` when both parameter sets are cached.
    pub fn build_config_annex_b(&self) -> Option<Vec<u8>> {
        let sps = self.sps.as_deref()?;
        let pps = self.pps.as_deref()?;
        let mut out = Vec::with_capacity(8 + sps.len() + pps.len());
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(sps);
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(pps);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_mixed_three_and_four_byte_start_codes() {
        let stream = [
            0, 0, 0, 1, 0x09, 0xF0, // AUD
            0, 0, 1, 0x67, 0x42, 0x00, 0x1F, // SPS (forbidden/nri bits set)
            0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // PPS
            0, 0, 1, 0x06, 0x05, // SEI
            0, 0, 0, 1, 0x65, 0x88, 0x84, // IDR
            0, 0, 1, 0x41, 0x9A, // Non-IDR
            0, 0, 1, 0x0C, 0x01, // Other (12 = filler data)
        ];

        let units = split_annex_b(&stream);
        assert_eq!(units.len(), 7);
        assert_eq!(units[0].nal_type, NalUnitType::Aud);
        assert_eq!(units[0].raw, &[0x09, 0xF0]);
        assert_eq!(units[1].nal_type, NalUnitType::Sps);
        assert_eq!(units[1].raw, &[0x67, 0x42, 0x00, 0x1F]);
        assert_eq!(units[2].nal_type, NalUnitType::Pps);
        assert_eq!(units[2].raw, &[0x68, 0xCE, 0x3C, 0x80]);
        assert_eq!(units[3].nal_type, NalUnitType::Sei);
        assert_eq!(units[3].raw, &[0x06, 0x05]);
        assert_eq!(units[4].nal_type, NalUnitType::IdrSlice);
        assert_eq!(units[4].raw, &[0x65, 0x88, 0x84]);
        assert_eq!(units[5].nal_type, NalUnitType::NonIdrSlice);
        assert_eq!(units[5].raw, &[0x41, 0x9A]);
        assert_eq!(units[6].nal_type, NalUnitType::Other(12));
        assert_eq!(units[6].raw, &[0x0C, 0x01]);
    }

    #[test]
    fn handles_consecutive_start_codes_and_leading_zeros() {
        let stream = [
            0, 0, 0, 0, 1, // leading zero + 4-byte start code
            0, 0, 1, // consecutive empty segment
            0, 0, 0, 1, 0x65, 0xAA, // IDR
            0, 0, 1, // trailing empty segment
        ];

        let units = split_annex_b(&stream);
        assert_eq!(units.len(), 1);
        assert_eq!(units[0].nal_type, NalUnitType::IdrSlice);
        assert_eq!(units[0].raw, &[0x65, 0xAA]);
    }

    #[test]
    fn handles_truncated_and_start_code_free_inputs_without_panicking() {
        assert!(split_annex_b(&[]).is_empty());
        assert!(split_annex_b(&[0]).is_empty());
        assert!(split_annex_b(&[0, 0]).is_empty());
        assert!(split_annex_b(&[0, 0, 1]).is_empty());
        assert!(split_annex_b(&[0, 0, 0, 1]).is_empty());
        assert!(split_annex_b(&[0x67, 0x42, 0x00, 0x1F]).is_empty());
    }

    #[test]
    fn caches_sps_pps_and_builds_annex_b_config() {
        let mut cache = SpsPpsCache::new();
        assert!(!cache.is_ready());
        assert!(cache.build_config_annex_b().is_none());

        let sps_only = [0, 0, 1, 0x67, 0x42, 0x00, 0x1F];
        assert!(cache.update_from_annex_b(&sps_only));
        assert!(!cache.is_ready());
        assert!(!cache.update_from_annex_b(&sps_only)); // unchanged

        let pps_only = [0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80];
        assert!(cache.update_from_annex_b(&pps_only));
        assert!(cache.is_ready());
        assert!(!cache.update_from_annex_b(&pps_only)); // unchanged

        assert_eq!(
            cache.build_config_annex_b().as_deref(),
            Some(
                &[
                    0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1F, // SPS
                    0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // PPS
                ][..]
            )
        );

        let updated_sps = [0, 0, 0, 1, 0x67, 0x64, 0x00, 0x28];
        assert!(cache.update_from_annex_b(&updated_sps));
        assert_eq!(cache.sps(), Some(&[0x67, 0x64, 0x00, 0x28][..]));

        cache.clear();
        assert!(!cache.is_ready());
    }

    #[test]
    fn detects_idr_presence() {
        let non_idr = [0, 0, 0, 1, 0x41, 0x9A, 0x00, 0x01];
        let sps_and_idr = [0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x65, 0x88];
        assert!(!SpsPpsCache::contains_idr(&non_idr));
        assert!(!SpsPpsCache::contains_idr(&[]));
        assert!(SpsPpsCache::contains_idr(&sps_and_idr));
    }

    #[test]
    fn nal_unit_type_round_trips_codes() {
        for (header, expected, code) in [
            (0x41, NalUnitType::NonIdrSlice, 1),
            (0x65, NalUnitType::IdrSlice, 5),
            (0x06, NalUnitType::Sei, 6),
            (0x67, NalUnitType::Sps, 7),
            (0x68, NalUnitType::Pps, 8),
            (0x09, NalUnitType::Aud, 9),
            (0x13, NalUnitType::Other(19), 19),
        ] {
            let parsed = NalUnitType::from_header(header);
            assert_eq!(parsed, expected);
            assert_eq!(parsed.code(), code);
        }
    }
}
