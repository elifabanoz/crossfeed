class CrossfeedError(Exception):
    """Base class for all errors raised by crossfeed."""


class ContractError(CrossfeedError):
    """A manifest, envelope or payload does not satisfy the contract."""


class SignatureError(ContractError):
    """The envelope signature is missing, unknown or invalid."""


class FrameError(CrossfeedError):
    """A datagram is not a well-formed crossfeed frame."""


class IndicatorError(CrossfeedError):
    """An indicator value cannot be normalized."""


class SourceError(CrossfeedError):
    """A feed is misconfigured or its response does not have the expected shape."""


class FetchError(SourceError):
    """A feed could not be downloaded within the fetch policy."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status
