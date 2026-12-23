"""Serial, cash-only simulated orders. The ledger uses integer paise throughout."""

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class OrderUpdate:
    order_id: str
    status: str
    quantity: int
    filled: int
    last_fill: int
    price_paise: int
    cash_paise: int
    holding: int


@dataclass
class Portfolio:
    cash_paise: int
    holdings: Counter[str] = field(default_factory=Counter)


@dataclass
class Order:
    order_id: str
    symbol: str
    side: str
    quantity: int
    price_paise: int
    submitted: datetime
    status: str = field(default="submitted", init=False)
    filled: int = field(default=0, init=False)

    def __post_init__(self):
        if self.side not in ("buy", "sell") or min(self.quantity, self.price_paise) <= 0:
            raise ValueError("Invalid side, quantity or price")

    def transition(self, book: Portfolio, action: str, units: int = 0) -> OrderUpdate:
        """Apply one exchange outcome. Modify changes unfilled order size only."""
        if self.status in ("cancelled", "completed", "rejected"):
            raise ValueError("Order already closed")
        last_fill = 0
        if self.status == "submitted":
            if action not in ("accept", "reject"):
                raise ValueError("Expected acknowledgement")
            self.status = "open" if action == "accept" else "rejected"
        elif action == "modify" and self.filled == 0 and units > 0:
            self.quantity = units
            self.status = "modified"
        elif action == "cancel":
            self.status = "cancelled"
        elif action == "fill" and 0 < units <= self.quantity - self.filled:
            signed_units = units if self.side == "buy" else -units
            new_cash = book.cash_paise - signed_units * self.price_paise
            new_holding = book.holdings[self.symbol] + signed_units
            if min(new_cash, new_holding) < 0:
                raise ValueError("Insufficient cash or holdings")
            book.cash_paise = new_cash
            book.holdings[self.symbol] = new_holding
            last_fill = units
            self.filled += units
            self.status = "completed" if self.filled == self.quantity else "partial"
        else:
            raise ValueError("Invalid order transition or quantity")
        return OrderUpdate(
            self.order_id, self.status, self.quantity, self.filled, last_fill,
            self.price_paise, book.cash_paise, book.holdings[self.symbol],
        )
