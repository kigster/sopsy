//! The answer: is there a way in without this machine?

/// Whether someone could open a file, or every file of a project, without this
/// machine.
///
/// The order matters: a project is as bad as its worst file, so a sum of
/// verdicts is their maximum. Only [`Elsewhere`](Self::Elsewhere) is good news,
/// and it needs evidence. Whatever sopsy does not know is
/// [`CannotTell`](Self::CannotTell).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum WaysIn {
    /// A key that is known to be outside this machine opens it.
    Elsewhere,
    /// sopsy does not know where every key is, or did not see every file.
    CannotTell,
    /// Every key that opens it is on this machine.
    OnlyThisMachine,
}
