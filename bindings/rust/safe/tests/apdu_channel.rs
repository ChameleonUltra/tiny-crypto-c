// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_capability = "apdu-channel")]

use core::num::{NonZeroU32, NonZeroUsize};
use tiny_crypto_rust::{
    apdu::{
        CardLimits, Channel, ChannelOptions, Command, GetResponseClass, LengthFormat, Transport,
        TransportError,
    },
    Error,
};

struct Script<'a> {
    steps: &'a [(&'a [u8], &'a [u8])],
    sent: usize,
}

impl Transport for Script<'_> {
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        let Some(&(expected, answer)) = self.steps.get(self.sent) else {
            return Err(TransportError);
        };
        if command != expected || answer.len() > response.len() {
            return Err(TransportError);
        }
        self.sent += 1;
        response[..answer.len()].copy_from_slice(answer);
        Ok(answer.len())
    }
}

#[test]
fn follows_get_response_and_corrects_the_length_once() {
    for original_class in [0x02, 0x0a] {
        let protected = original_class == 0x0a;
        let original = [original_class, 0xca, 0, 0, 2];
        let transcript: &[(&[u8], &[u8])] = &[
            (&original, &[0x11, 0x61, 2]),
            (&[0x02, 0xc0, 0, 0, 2], &[0x6c, 1]),
            (&[0x02, 0xc0, 0, 0, 1], &[0x22, 0x90, 0]),
        ];
        let steps = if protected {
            &transcript[..2]
        } else {
            transcript
        };
        let mut transport = Script { steps, sent: 0 };
        let mut scratch = [0x55; 261];
        let mut output = [0x55; 16];
        let options =
            ChannelOptions::new(LengthFormat::Short, NonZeroUsize::new(steps.len()).unwrap());
        let mut channel = Channel::new(&mut transport, &mut scratch, options).unwrap();
        channel
            .restrict(
                CardLimits {
                    command_bytes: NonZeroUsize::new(5),
                    response_bytes: NonZeroUsize::new(4),
                },
                GetResponseClass::LogicalChannel,
            )
            .unwrap();
        let command =
            Command::new(original_class, 0xca, [0, 0]).expecting(NonZeroU32::new(2).unwrap());
        let response = channel.exchange(&command, &mut output).unwrap();
        let (data, sw) = if protected {
            (&[0x11][..], [0x6c, 1])
        } else {
            (&[0x11, 0x22][..], [0x90, 0])
        };
        assert_eq!(response.data(), data);
        assert_eq!(response.status().to_bytes(), sw);
        assert_eq!(channel.exchanges_left(), 0);
        assert_eq!(channel.exchange(&command, &mut output), Err(Error::Limit));
        drop(channel);
        assert_eq!(transport.sent, steps.len());
        assert_eq!(scratch, [0; 261]);
    }
}

#[test]
fn proprietary_exchange_returns_procedure_status_without_follow_up() {
    let frame = &[0x84, 0xca, 0x9f, 0x7f, 2, 1, 2, 16][..];
    let steps: &[(&[u8], &[u8])] = &[(frame, &[0xa1, 0x61, 2]), (frame, &[0x6c, 3])];
    let mut transport = Script { steps, sent: 0 };
    let mut scratch = [0; 32];
    let mut output = [0; 18];
    let options = ChannelOptions::new(LengthFormat::Short, NonZeroUsize::new(2).unwrap());
    let mut channel = Channel::new(&mut transport, &mut scratch, options).unwrap();
    let command = Command::new(0x84, 0xca, [0x9f, 0x7f])
        .with_data(&[1, 2])
        .expecting(NonZeroU32::new(16).unwrap());
    let first = channel.exchange_proprietary(&command, &mut output).unwrap();
    assert_eq!(first.data(), &[0xa1]);
    assert_eq!(first.status().to_bytes(), [0x61, 2]);
    assert_eq!(channel.exchanges_left(), 1);
    let second = channel.exchange_proprietary(&command, &mut output).unwrap();
    assert!(second.data().is_empty());
    assert_eq!(second.status().to_bytes(), [0x6c, 3]);
    assert_eq!(channel.exchanges_left(), 0);
}

struct InvalidTransport {
    sent: usize,
}

impl Transport for InvalidTransport {
    fn exchange(&mut self, _: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.sent += 1;
        response.fill(0x90);
        Ok(response.len() + 1)
    }
}

#[test]
fn rejects_out_of_range_transport_length_and_stops_the_channel() {
    let mut transport = InvalidTransport { sent: 0 };
    let mut scratch = [0x55; 261];
    let mut output = [0x55; 16];
    let options = ChannelOptions::new(LengthFormat::Short, NonZeroUsize::new(2).unwrap());
    let mut channel = Channel::new(&mut transport, &mut scratch, options).unwrap();
    let command = Command::new(0, 0xca, [0, 0]);
    assert_eq!(
        channel.exchange(&command, &mut output),
        Err(Error::NativeFailure)
    );
    assert_eq!(output, [0; 16]);
    output.fill(0x55);
    assert_eq!(
        channel.exchange(&command, &mut output),
        Err(Error::NativeFailure)
    );
    assert_eq!(output, [0x55; 16]);
    assert_eq!(channel.exchanges_left(), 1);
    drop(channel);
    assert_eq!(transport.sent, 1);
    assert_eq!(scratch, [0; 261]);
}

#[test]
fn transport_panic_stops_the_channel_and_wipes_partial_output() {
    struct Panics;
    impl Transport for Panics {
        fn exchange(&mut self, _: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
            response.fill(0xab);
            panic!("transport interrupted")
        }
    }

    let mut scratch = [0x55; 261];
    let mut output = [0x55; 16];
    let options = ChannelOptions::new(LengthFormat::Short, NonZeroUsize::new(2).unwrap());
    let command = Command::new(0, 0xca, [0, 0]);
    let mut transport = Panics;
    let mut channel = Channel::new(&mut transport, &mut scratch, options).unwrap();
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = channel.exchange(&command, &mut output);
    }));
    assert!(unwind.is_err());
    assert_eq!(output, [0; 16]);
    assert_eq!(channel.exchanges_left(), 1);
    assert_eq!(
        channel.exchange(&command, &mut output),
        Err(Error::NativeFailure)
    );
    drop(channel);
    assert_eq!(scratch, [0; 261]);
}
