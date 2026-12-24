//! Terminal images, descriptor snapshots and their verified restoration.
//!
//! [`Restored`] is the only proof that shared stream state was put back. It cannot be built outside
//! this module, and a failed or lost restoration never yields one.

use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use rustix::io::Errno;
use rustix::termios::{
    tcflush, tcgetattr, tcsetattr, ControlModes, InputModes, LocalModes, OptionalActions,
    OutputModes, QueueSelector, SpecialCodeIndex, Termios,
};

use super::tmux_stream_identity::{admit_streams, Endpoint, StreamClass};
use crate::prompt::PromptError;

/// Words and character framing of the prompt that uses a snapshot.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Surface {
    /// Noun of every stream and terminal diagnostic.
    pub(crate) noun: &'static str,
    /// Whether the image keeps the character size and parity that the terminal had.
    pub(crate) keeps_framing: bool,
}

const POPUP: Surface = Surface {
    noun: "popup",
    keeps_framing: false,
};

/// Verifies the identity and direction of an input and an output without changing either.
type Admission = fn(&OwnedFd, &OwnedFd) -> Result<(Endpoint, Endpoint), PromptError>;

/// Character value that disables a special input code on this host.
#[cfg(target_os = "linux")]
const DISABLED_CODE: u8 = 0;
#[cfg(not(target_os = "linux"))]
const DISABLED_CODE: u8 = 0xff;

const SPECIAL_CODES: [SpecialCodeIndex; 16] = [
    SpecialCodeIndex::VINTR,
    SpecialCodeIndex::VQUIT,
    SpecialCodeIndex::VERASE,
    SpecialCodeIndex::VKILL,
    SpecialCodeIndex::VEOF,
    SpecialCodeIndex::VTIME,
    SpecialCodeIndex::VMIN,
    SpecialCodeIndex::VSTART,
    SpecialCodeIndex::VSTOP,
    SpecialCodeIndex::VSUSP,
    SpecialCodeIndex::VEOL,
    SpecialCodeIndex::VREPRINT,
    SpecialCodeIndex::VDISCARD,
    SpecialCodeIndex::VWERASE,
    SpecialCodeIndex::VLNEXT,
    SpecialCodeIndex::VEOL2,
];

/// Terminal and flag operations of the operating system. Tests replace single operations.
pub(crate) trait DescriptorAdapter: Send + Sync {
    fn attributes(&self, fd: &OwnedFd) -> Result<Termios, Errno> {
        tcgetattr(fd)
    }

    fn set_attributes(&self, fd: &OwnedFd, attributes: &Termios) -> Result<(), Errno> {
        tcsetattr(fd, OptionalActions::Now, attributes)
    }

    fn flags(&self, fd: &OwnedFd) -> Result<OFlags, Errno> {
        fcntl_getfl(fd)
    }

    fn set_flags(&self, fd: &OwnedFd, flags: OFlags) -> Result<(), Errno> {
        fcntl_setfl(fd, flags)
    }

    fn discard_input(&self, fd: &OwnedFd) -> Result<(), Errno> {
        tcflush(fd, QueueSelector::IFlush)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SystemDescriptors;

impl DescriptorAdapter for SystemDescriptors {}

/// Proof that every changed surviving setting was read back equal to its original.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Restored(());

/// Refused capture. It carries the proof because nothing was changed yet.
#[derive(Debug)]
pub(crate) struct CaptureRefused {
    pub(crate) cause: PromptError,
    pub(crate) unchanged: Restored,
}

/// Result of a restoration attempt.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Restoration {
    Verified(Restored),
    /// Only the attributes of the admitted input terminal were lost. Everything else verified.
    InputTerminalLost,
    Failed(String),
}

struct Saved {
    fd: OwnedFd,
    endpoint: Endpoint,
    flags: OFlags,
    attributes: Option<Termios>,
}

/// Original state of both streams on retained duplicates.
pub(crate) struct StreamSnapshot {
    surface: Surface,
    adapter: Arc<dyn DescriptorAdapter>,
    input: Saved,
    output: Saved,
}

impl Surface {
    fn stream_error(self, action: &str, err: Errno) -> PromptError {
        let noun = self.noun;
        PromptError::Io(format!("failed to {action} {noun} stream state: {err}"))
    }

    #[cfg(target_os = "linux")]
    fn require_ordinary_discipline(self, attributes: &Termios) -> Result<(), PromptError> {
        if attributes.line_discipline == 0 {
            Ok(())
        } else {
            let noun = self.noun;
            Err(PromptError::Io(format!(
                "{noun} terminal does not use the ordinary line discipline"
            )))
        }
    }

    #[cfg(not(target_os = "linux"))]
    const fn require_ordinary_discipline(self, _attributes: &Termios) -> Result<(), PromptError> {
        Ok(())
    }
}

impl Saved {
    fn capture(
        surface: Surface,
        adapter: &dyn DescriptorAdapter,
        fd: OwnedFd,
        endpoint: Endpoint,
    ) -> Result<Self, PromptError> {
        let read_error = |err| surface.stream_error("read", err);
        let flags = adapter.flags(&fd).map_err(read_error)?;
        let attributes = if endpoint.class == StreamClass::Terminal {
            let attributes = adapter.attributes(&fd).map_err(read_error)?;
            surface.require_ordinary_discipline(&attributes)?;
            Some(attributes)
        } else {
            None
        };
        Ok(Self {
            fd,
            endpoint,
            flags,
            attributes,
        })
    }
}

fn same_attributes(left: &Termios, right: &Termios) -> bool {
    left.input_modes == right.input_modes
        && left.output_modes == right.output_modes
        && left.control_modes == right.control_modes
        && left.local_modes == right.local_modes
        && SPECIAL_CODES
            .iter()
            .all(|&code| left.special_codes[code] == right.special_codes[code])
}

/// Input flags that can change, withhold or invent a reply byte.
fn altering_input_modes() -> InputModes {
    let modes = InputModes::BRKINT
        | InputModes::IGNPAR
        | InputModes::PARMRK
        | InputModes::INPCK
        | InputModes::ISTRIP
        | InputModes::INLCR
        | InputModes::IGNCR
        | InputModes::ICRNL
        | InputModes::IXON
        | InputModes::IXOFF
        | InputModes::IXANY;
    #[cfg(target_os = "linux")]
    let modes = modes | InputModes::IUCLC;
    modes
}

fn make_input_faithful(image: &mut Termios, keeps_framing: bool) {
    image.input_modes.remove(altering_input_modes());
    image
        .local_modes
        .remove(LocalModes::ICANON | LocalModes::ISIG | LocalModes::IEXTEN);
    if !keeps_framing {
        image
            .control_modes
            .remove(ControlModes::CSIZE | ControlModes::PARENB);
        image.control_modes.insert(ControlModes::CS8);
    }
    image.special_codes[SpecialCodeIndex::VMIN] = 1;
    image.special_codes[SpecialCodeIndex::VTIME] = 0;
}

fn silence_echo(image: &mut Termios) {
    image.local_modes.remove(
        LocalModes::ECHO
            | LocalModes::ECHOE
            | LocalModes::ECHOK
            | LocalModes::ECHONL
            | LocalModes::ECHOCTL
            | LocalModes::ECHOKE
            | LocalModes::ECHOPRT,
    );
}

fn make_output_faithful(image: &mut Termios) {
    image.output_modes = OutputModes::OPOST | OutputModes::ONLCR;
    image.local_modes.remove(LocalModes::FLUSHO);
}

impl StreamSnapshot {
    /// Records the streams of a popup. See [`Self::capture_for`].
    pub(crate) fn capture(
        adapter: Arc<dyn DescriptorAdapter>,
        input: OwnedFd,
        output: OwnedFd,
    ) -> Result<Self, CaptureRefused> {
        Self::capture_for(POPUP, admit_streams, adapter, input, output)
    }

    /// Verifies identity and direction, then records the originals without changing anything.
    pub(crate) fn capture_for(
        surface: Surface,
        admission: Admission,
        adapter: Arc<dyn DescriptorAdapter>,
        input: OwnedFd,
        output: OwnedFd,
    ) -> Result<Self, CaptureRefused> {
        let saved = admission(&input, &output).and_then(|(source, sink)| {
            let input = Saved::capture(surface, adapter.as_ref(), input, source)?;
            let output = Saved::capture(surface, adapter.as_ref(), output, sink)?;
            Ok((input, output))
        });
        match saved {
            Ok((input, output)) => Ok(Self {
                surface,
                adapter,
                input,
                output,
            }),
            Err(cause) => Err(CaptureRefused {
                cause,
                unchanged: Restored(()),
            }),
        }
    }

    pub(crate) const fn surface(&self) -> Surface {
        self.surface
    }

    pub(crate) const fn input(&self) -> &OwnedFd {
        &self.input.fd
    }

    pub(crate) const fn output(&self) -> &OwnedFd {
        &self.output.fd
    }

    pub(crate) const fn input_class(&self) -> StreamClass {
        self.input.endpoint.class
    }

    pub(crate) const fn output_class(&self) -> StreamClass {
        self.output.endpoint.class
    }

    /// Interrupt byte that was active before any mode change, if signals were enabled.
    pub(crate) fn active_interrupt(&self) -> Option<u8> {
        let original = self.input.attributes.as_ref()?;
        let has_signals = original.local_modes.contains(LocalModes::ISIG);
        self.enabled_code(SpecialCodeIndex::VINTR)
            .filter(|_| has_signals)
    }

    /// Special character of the original settings, unless it was disabled there.
    pub(crate) fn enabled_code(&self, index: SpecialCodeIndex) -> Option<u8> {
        let code = self.input.attributes.as_ref()?.special_codes[index];
        (code != DISABLED_CODE).then_some(code)
    }

    /// Image required while the prompt owns the streams. A shared terminal gets both halves.
    fn image(&self, saved: &Saved) -> Option<Termios> {
        let mut image = saved.attributes.clone()?;
        silence_echo(&mut image);
        if saved.endpoint == self.input.endpoint {
            make_input_faithful(&mut image, self.surface.keeps_framing);
        }
        if saved.endpoint == self.output.endpoint {
            make_output_faithful(&mut image);
        }
        Some(image)
    }

    /// Applies both images and requires each one to read back exactly.
    pub(crate) fn configure(&self) -> Result<(), PromptError> {
        let change_error = |err| self.surface.stream_error("change", err);
        for saved in [&self.input, &self.output] {
            self.adapter
                .set_flags(&saved.fd, saved.flags | OFlags::NONBLOCK)
                .map_err(change_error)?;
            if let Some(image) = self.image(saved) {
                self.adapter
                    .set_attributes(&saved.fd, &image)
                    .map_err(change_error)?;
            }
        }
        self.require_configured()
    }

    /// Rechecks the identity and the complete effective image of both streams.
    pub(crate) fn require_configured(&self) -> Result<(), PromptError> {
        for saved in [&self.input, &self.output] {
            let verify_error = |err| self.surface.stream_error("verify", err);
            let flags = self.adapter.flags(&saved.fd).map_err(verify_error)?;
            let mut faithful =
                flags.contains(OFlags::NONBLOCK) && saved.endpoint.is_unchanged(&saved.fd);
            if let Some(image) = self.image(saved) {
                let current = self.adapter.attributes(&saved.fd).map_err(verify_error)?;
                self.surface.require_ordinary_discipline(&current)?;
                faithful &= same_attributes(&current, &image);
            }
            if !faithful {
                let noun = self.surface.noun;
                return Err(PromptError::Io(format!(
                    "{noun} stream does not have the required faithful settings"
                )));
            }
        }
        Ok(())
    }

    /// Drops typeahead of the input terminal. Other sources keep their data.
    pub(crate) fn discard_typeahead(&self) -> Result<(), PromptError> {
        if self.input.endpoint.class != StreamClass::Terminal {
            return Ok(());
        }
        self.adapter
            .discard_input(&self.input.fd)
            .map_err(|err| self.surface.stream_error("arm", err))
    }

    /// Attempts every restore, whatever failed before. [`Self::verify`] completes the proof.
    pub(crate) fn put_back(&self) -> Faults {
        let mut faults = Faults::default();
        for saved in [&self.output, &self.input] {
            if let Some(original) = &saved.attributes {
                let result = self.adapter.set_attributes(&saved.fd, original);
                faults.attributes(result, self.is_input_terminal(saved));
            }
            faults.flags(self.adapter.set_flags(&saved.fd, saved.flags));
        }
        faults
    }

    /// Compares both streams with their originals without changing anything. Earlier faults stay.
    pub(crate) fn verify(&self, mut faults: Faults) -> Restoration {
        for saved in [&self.output, &self.input] {
            faults.equal(saved.endpoint.is_unchanged(&saved.fd));
            if let Some(original) = &saved.attributes {
                let result = self
                    .adapter
                    .attributes(&saved.fd)
                    .map(|current| faults.equal(same_attributes(&current, original)));
                faults.attributes(result, self.is_input_terminal(saved));
            }
            let result = self
                .adapter
                .flags(&saved.fd)
                .map(|current| faults.equal(current == saved.flags));
            faults.flags(result);
        }
        faults.finish(self.surface)
    }

    fn is_input_terminal(&self, saved: &Saved) -> bool {
        saved.endpoint == self.input.endpoint
    }
}

/// Accumulated restoration faults. A loss never hides another failure.
#[must_use]
#[derive(Debug, Default)]
pub(crate) struct Faults {
    lost: bool,
    failure: Option<String>,
}

impl Faults {
    fn fail(&mut self, detail: impl std::fmt::Display) {
        self.failure.get_or_insert_with(|| detail.to_string());
    }

    fn equal(&mut self, equal: bool) {
        if !equal {
            self.fail("readback differs from the original");
        }
    }

    fn flags(&mut self, result: Result<(), Errno>) {
        if let Err(err) = result {
            self.fail(err);
        }
    }

    fn attributes(&mut self, result: Result<(), Errno>, is_input_terminal: bool) {
        match result {
            Ok(()) => {}
            Err(Errno::IO | Errno::NXIO | Errno::BADF) if is_input_terminal => self.lost = true,
            Err(err) => self.fail(err),
        }
    }

    fn finish(self, surface: Surface) -> Restoration {
        let noun = surface.noun;
        match self.failure {
            Some(detail) => {
                Restoration::Failed(format!("{noun} stream restoration failed: {detail}"))
            }
            None if self.lost => Restoration::InputTerminalLost,
            None => Restoration::Verified(Restored(())),
        }
    }
}
