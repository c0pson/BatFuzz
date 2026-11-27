"""Buggy example app - a tiny online shop order pipeline.

Every function contains a deliberate bug (except ``format_price``) to
demonstrate what BatFuzz finds. Run it with::

    python -m batfuzz examples
"""

import math
import struct
import warnings

from batfuzz import fuzz

SEAT_LETTERS = "ABCDEF"
"""Seat letters of a row in the delivery van booking system."""


@fuzz
def apply_discount(price: float, percent: int) -> int:
    """Return the discounted price in cents.

    Bug: ``round`` of an infinite or ``nan`` price raises ``OverflowError``
    or ``ValueError``. A negative discount only emits a warning.

    Args:
        price: The price in currency units.
        percent: The discount in percent.

    Returns:
        int: The discounted price in cents.
    """
    if percent < 0:
        warnings.warn("negative discount increases the price", RuntimeWarning)
    discounted = price * (100 - min(percent, 100)) / 100
    return round(discounted * 100)


@fuzz(iterations=10_000)
def normalize_coupon(code: str) -> str:
    """Upper-case a coupon code and compute its checksum.

    Bug: assumes ``str.upper`` keeps the length, which is false for
    characters such as ``"ß"`` (upper-cased to ``"SS"``), so the loop runs
    past the end of the original code.

    Args:
        code: The coupon code typed by the customer.

    Returns:
        str: The normalized code followed by its checksum.
    """
    upper = code.upper()
    checksum = 0
    for i in range(len(upper)):
        checksum ^= ord(upper[i]) ^ ord(code[i])
    return f"{upper}-{checksum:02x}"


@fuzz(seeds=[{"data": b"BF\x01\x05hello"}])
def decode_packet(data: bytes) -> dict[str, object]:
    """Decode an order packet received from the mobile app.

    The packet format is ``b"BF"``, a version byte, a length byte, the
    UTF-8 payload and, since version 3, a checksum byte. The seed gives the
    fuzzer a valid packet to start from, because random bytes almost never
    start with the magic ``b"BF"``.

    Bug: the payload is decoded without handling invalid UTF-8, and the
    checksum is read without checking that the packet is long enough.

    Args:
        data: The raw packet.

    Returns:
        dict[str, object]: The decoded fields, or an empty dict for packets
        with a wrong header.
    """
    if len(data) < 4 or data[:2] != b"BF":
        return {}
    version, length = data[2], data[3]
    payload = data[4:4 + length].decode("utf-8")
    packet: dict[str, object] = {"version": version, "payload": payload}
    if version > 2:
        packet["checksum"] = data[4 + length]
    return packet


@fuzz
def seat_label(row: int, seat: str) -> str:
    """Return the label of a seat, for example ``"07C"``.

    Bug: any single upper-case letter is accepted, but only ``A``-``F``
    exist, so letters such as ``"G"`` or ``"Ä"`` index past ``SEAT_LETTERS``.

    Args:
        row: The row number.
        seat: The seat letter.

    Returns:
        str: The seat label, or ``"?"`` for anything but a single upper-case
        letter.
    """
    if len(seat) != 1 or not (seat.isalpha() and seat.isupper()):
        return "?"
    letter = SEAT_LETTERS[ord(seat) - ord("A")]
    return f"{row:02d}{letter}"


@fuzz(iterations=2000)
def checkout(total: float, items: int, express: bool) -> bytes:
    """Serialize an order for the warehouse system.

    Bug: express orders store the item count as an unsigned 16-bit integer,
    so more than 65535 items (or a negative count) raise ``struct.error``.
    The fuzzer has to find ``express=True`` together with a large ``items``.

    Args:
        total: The order total.
        items: The number of items.
        express: Whether the order uses express delivery.

    Returns:
        bytes: The serialized order.
    """
    if express and items != 0:
        return struct.pack("<dH", total, items)
    return struct.pack("<dq", total, max(min(items, 2**63 - 1), -(2**63)))


@fuzz
def median_rating(ratings: bytearray) -> int:
    """Return the median of customer ratings stored as bytes.

    Bug: an empty array has no middle element.

    Args:
        ratings: Ratings from 0 to 255.

    Returns:
        int: The median rating.
    """
    ordered = sorted(ratings)
    return ordered[len(ordered) // 2]


@fuzz(iterations=3000)
def signal_strength(z: complex) -> float:
    """Return the strength of a courier's GPS signal in decibels.

    Bug: ``log10`` fails for a zero signal, and ``abs`` overflows when both
    parts are close to the largest float. The overflow is the hardest bug
    in this file, as it does not reach any new code before crashing, so it
    is found only in some runs.

    Args:
        z: The complex signal sample.

    Returns:
        float: The signal strength in decibels.
    """
    magnitude = abs(z)
    return 20 * math.log10(magnitude)


@fuzz
def legacy_tax(amount: float, legacy: bool) -> float:
    """Compute VAT, optionally with the old tax tables.

    Not a crash: the legacy mode only emits a ``DeprecationWarning``.

    Args:
        amount: The net amount.
        legacy: Whether to use the deprecated tax tables.

    Returns:
        float: The gross amount.
    """
    if legacy:
        warnings.warn("legacy tax tables are deprecated", DeprecationWarning)
        return amount * 1.22
    return amount * 1.23


@fuzz(mem_limit="64M")
def print_labels(copies: int) -> int:
    """Render shipping labels into a print buffer, one 1 MB page per copy.

    Bug: up to 1000 copies are allowed, so a single request can allocate
    about 1 GB. Without a limit this succeeds silently on most machines;
    with ``mem_limit="64M"`` more than about 60 copies is reported as a
    memory finding.

    Args:
        copies: The number of labels to print.

    Returns:
        int: The size of the print buffer in bytes.
    """
    if not 0 < copies <= 1000:
        return 0
    buffer = bytearray(copies * 1_000_000)
    return len(buffer)


@fuzz(iterations=300, timeout=0.05)
def days_until_restocked(stock: int, delivery: int) -> int:
    """Return how many days of deliveries it takes to fill a shelf to 100.

    Bug: negative deliveries are rejected, but a delivery of ``0`` never
    fills the shelf, so the loop runs forever. A very negative stock also
    makes the loop run for an impractically long time. With
    ``timeout=0.05`` both are reported as a timeout instead of hanging.

    Args:
        stock: The current stock.
        delivery: The number of items delivered per day.

    Returns:
        int: The number of days, or ``-1`` for a negative delivery.
    """
    if delivery < 0:
        return -1
    days = 0
    while stock < 100:
        stock += delivery
        days += 1
    return days


@fuzz
def items_per_box(items: int, boxes: int) -> int:
    """Split items evenly into boxes for the packing station.

    Bug: ``/`` is true division and returns a ``float``, although the
    function promises an ``int`` (``//`` was meant). Nothing crashes here,
    but callers using the result as a count or an index will. BatFuzz
    reports it as an invalid return.

    Args:
        items: The number of items.
        boxes: The number of boxes.

    Returns:
        int: The number of items per box, or ``0`` without boxes.
    """
    if boxes <= 0:
        return 0
    return items / boxes


@fuzz
def format_price(cents: int) -> str:
    """Format a price given in cents, for example ``"12.05"``.

    Correct for every integer, so the fuzzer reports it as OK.

    Args:
        cents: The price in cents.

    Returns:
        str: The formatted price.
    """
    sign = "-" if cents < 0 else ""
    whole, rest = divmod(abs(cents), 100)
    return f"{sign}{whole}.{rest:02d}"
