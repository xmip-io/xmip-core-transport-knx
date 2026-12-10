//! The cEMI `L_Data` frame KNXnet/IP tunnels: a message code, the two control
//! fields, an individual source address, a group destination address, the
//! length, and the TPCI/APCI bytes of an `A_GroupValue_Write` with its data.
//! A standard frame carries fourteen bytes of data; an extended frame,
//! which this crate sends, carries two hundred and fifty-four.

use std::fmt;

use transport::error::{Result, protocol_error};

/// A data request from the client to the bus.
pub const L_DATA_REQ: u8 = 0x11;
/// A data indication from the bus to the client.
#[cfg(test)]
const L_DATA_IND: u8 = 0x29;

/// The most data an extended frame's length byte can say, less the APCI
/// byte it also counts.
pub const MAX_DATA: usize = 254;
/// The most data a standard frame carries.
const MAX_STANDARD_DATA: usize = 14;

/// Control field 1 of an extended frame: not repeated, system broadcast,
/// low priority.
const CONTROL_EXTENDED: u8 = 0x3c;
/// Control field 1 of a standard frame: the same with the frame-type bit.
const CONTROL_STANDARD: u8 = 0xbc;
/// Control field 2: a group address, hop count six.
const CONTROL_GROUP: u8 = 0xe0;
/// TPCI unnumbered data, APCI `A_GroupValue_Write`.
const GROUP_VALUE_WRITE: [u8; 2] = [0x00, 0x80];

/// An individual address, `area.line.device`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndividualAddress(pub u16);

impl IndividualAddress {
    #[must_use]
    pub const fn new(area: u8, line: u8, device: u8) -> Self {
        Self((area as u16 & 0x0f) << 12 | (line as u16 & 0x0f) << 8 | device as u16)
    }
}

impl fmt::Display for IndividualAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}",
            self.0 >> 12,
            (self.0 >> 8) & 0x0f,
            self.0 & 0xff
        )
    }
}

/// A group address, `main/middle/sub`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupAddress(pub u16);

impl GroupAddress {
    #[must_use]
    pub const fn new(main: u8, middle: u8, sub: u8) -> Self {
        Self((main as u16 & 0x1f) << 11 | (middle as u16 & 0x07) << 8 | sub as u16)
    }

    /// `1/2/3` as a group address.
    ///
    /// # Errors
    /// Not three numbers within five, three and eight bits.
    pub fn parse(text: &str) -> Result<Self> {
        let refused = || protocol_error(format!("{text:?} is not a group address"));
        let mut parts = text.split('/').map(|part| part.parse::<u8>().ok());
        let (Some(Some(main)), Some(Some(middle)), Some(Some(sub)), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(refused());
        };
        if main > 31 || middle > 7 {
            return Err(refused());
        }
        Ok(Self::new(main, middle, sub))
    }
}

impl fmt::Display for GroupAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}/{}",
            self.0 >> 11,
            (self.0 >> 8) & 0x07,
            self.0 & 0xff
        )
    }
}

/// One group value written to the bus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Telegram {
    pub source: IndividualAddress,
    pub destination: GroupAddress,
    pub data: Vec<u8>,
}

impl Telegram {
    /// A telegram, refusing more data than an extended frame says.
    ///
    /// # Errors
    /// Data over [`MAX_DATA`].
    pub fn new(source: IndividualAddress, destination: GroupAddress, data: &[u8]) -> Result<Self> {
        if data.len() > MAX_DATA {
            return Err(protocol_error("more data than one extended frame carries"));
        }
        Ok(Self {
            source,
            destination,
            data: data.to_vec(),
        })
    }

    /// The frame under `message_code`, standard where the data fits.
    ///
    /// # Errors
    /// Data over [`MAX_DATA`], whose length the frame's byte cannot say.
    pub fn encode(&self, message_code: u8) -> Result<Vec<u8>> {
        let length = self
            .data
            .len()
            .checked_add(1)
            .and_then(|counted| u8::try_from(counted).ok())
            .ok_or_else(|| protocol_error("more data than one extended frame carries"))?;
        let control = if self.data.len() <= MAX_STANDARD_DATA {
            CONTROL_STANDARD
        } else {
            CONTROL_EXTENDED
        };
        let mut out = vec![message_code, 0, control, CONTROL_GROUP];
        out.extend_from_slice(&self.source.0.to_be_bytes());
        out.extend_from_slice(&self.destination.0.to_be_bytes());
        out.push(length);
        out.extend_from_slice(&GROUP_VALUE_WRITE);
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    /// The message code and telegram `bytes` carry.
    ///
    /// # Errors
    /// A frame cut off, additional information (which this crate does not
    /// carry), a destination that is not a group, a length the bytes do not
    /// match, or an APCI that is not a group value write.
    pub fn decode(bytes: &[u8]) -> Result<(u8, Self)> {
        let cut = || protocol_error("a cEMI frame cut off inside its header");
        let ([code, additional, _, control, s0, s1, d0, d1, length], apdu) =
            bytes.split_first_chunk::<9>().ok_or_else(cut)?;
        if *additional != 0 {
            return Err(protocol_error(
                "additional information this crate does not carry",
            ));
        }
        if control & 0x80 == 0 {
            return Err(protocol_error(
                "an individual destination where a group was due",
            ));
        }
        // The length counts the APCI byte and the data, not the TPCI before.
        if apdu.len().checked_sub(1) != Some(usize::from(*length)) {
            return Err(protocol_error("a length the frame does not match"));
        }
        let ([tpci, apci], data) = apdu.split_first_chunk::<2>().ok_or_else(cut)?;
        if tpci & 0xfc != 0 || apci & 0xc0 != 0x80 {
            return Err(protocol_error("not a group value write"));
        }
        Ok((
            *code,
            Self {
                source: IndividualAddress(u16::from_be_bytes([*s0, *s1])),
                destination: GroupAddress(u16::from_be_bytes([*d0, *d1])),
                data: data.to_vec(),
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_short_write_is_a_standard_frame_and_a_long_one_extended() {
        let telegram = Telegram::new(
            IndividualAddress::new(1, 1, 10),
            GroupAddress::new(1, 2, 3),
            &[0x01],
        )
        .expect("telegram");
        let bytes = telegram.encode(L_DATA_REQ).expect("encode");
        assert_eq!(
            bytes,
            [
                0x11, 0x00, 0xbc, 0xe0, 0x11, 0x0a, 0x0a, 0x03, 0x02, 0x00, 0x80, 0x01
            ]
        );
        assert_eq!(
            Telegram::decode(&bytes).expect("decode"),
            (L_DATA_REQ, telegram)
        );
        let long = Telegram::new(
            IndividualAddress::new(1, 1, 10),
            GroupAddress::new(1, 2, 3),
            &[7; MAX_DATA],
        )
        .expect("telegram");
        let bytes = long.encode(L_DATA_IND).expect("encode");
        assert_eq!(bytes[2], 0x3c, "extended");
        assert_eq!(bytes[8], 255);
        assert_eq!(
            Telegram::decode(&bytes).expect("decode"),
            (L_DATA_IND, long)
        );
        assert_matches!(
            Telegram::new(IndividualAddress(0), GroupAddress(0), &[0; MAX_DATA + 1]),
            Err(_)
        );
        let over = Telegram {
            source: IndividualAddress(0),
            destination: GroupAddress(0),
            data: vec![0; MAX_DATA + 1],
        };
        assert_matches!(
            over.encode(L_DATA_REQ),
            Err(_),
            "a length its byte cannot say"
        );
    }

    #[test]
    fn what_is_not_a_group_value_write_is_refused() {
        let bytes = Telegram::new(IndividualAddress(0x110a), GroupAddress(0x0a03), b"x")
            .expect("telegram")
            .encode(L_DATA_REQ)
            .expect("encode");
        assert_matches!(Telegram::decode(&bytes[..8]), Err(_), "cut off");
        assert_matches!(Telegram::decode(&bytes[..11]), Err(_), "length");
        let mut bad = bytes.clone();
        bad[1] = 2;
        assert_matches!(Telegram::decode(&bad), Err(_), "additional info");
        let mut bad = bytes.clone();
        bad[3] = 0x60;
        assert_matches!(Telegram::decode(&bad), Err(_), "individual destination");
        let mut bad = bytes;
        bad[10] = 0x00;
        assert_matches!(Telegram::decode(&bad), Err(_), "a group value read");
    }

    #[test]
    fn addresses_read_from_text_and_write_back_to_it() {
        assert_eq!(
            GroupAddress::parse("1/2/3").expect("group"),
            GroupAddress(0x0a03)
        );
        assert_eq!(GroupAddress(0x0a03).to_string(), "1/2/3");
        assert_eq!(
            GroupAddress::parse("31/7/255").expect("group").to_string(),
            "31/7/255"
        );
        assert_matches!(GroupAddress::parse("32/0/0"), Err(_));
        assert_matches!(GroupAddress::parse("1/8/0"), Err(_));
        assert_matches!(GroupAddress::parse("1/2"), Err(_));
        assert_matches!(GroupAddress::parse("1/2/3/4"), Err(_));
        assert_matches!(GroupAddress::parse("a/b/c"), Err(_));
        assert_eq!(IndividualAddress::new(15, 15, 255).to_string(), "15.15.255");
        assert_eq!(IndividualAddress::new(1, 1, 10).0, 0x110a);
    }
}
