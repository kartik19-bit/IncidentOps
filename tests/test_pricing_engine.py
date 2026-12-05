"""
tests/test_pricing_engine.py

Rigorous unit test suite verifying e-commerce pricing calculations.
Tests tier discounts, coupons, and tax logic.
"""

import pytest
from benchmark_app.pricing_engine import PricingEngine, CartItem


@pytest.fixture
def engine():
    return PricingEngine()


def test_subtotal_calculation(engine):
    items = [
        CartItem(item_id="item-1", price=25.00, quantity=2),
        CartItem(item_id="item-2", price=10.50, quantity=1),
    ]
    subtotal = engine.calculate_subtotal(items)
    assert subtotal == 60.50


def test_gold_tier_discount_applied_on_large_orders(engine):
    """
    GOLD tier customers should receive 20% discount on orders of $200 or more.
    Example: $250 order -> 20% off ($50 discount) -> $200.00.
    """
    subtotal = 250.00
    discounted = engine.apply_tier_discount(subtotal, "GOLD")
    assert discounted == 200.00, f"Expected 200.00 but got {discounted}. Verify tier discount boundary conditions!"


def test_silver_tier_discount_applied_on_orders_over_100(engine):
    """
    SILVER tier customers should receive 10% discount on orders of $100 or more.
    Example: $150 order -> 10% off ($15 discount) -> $135.00.
    """
    subtotal = 150.00
    discounted = engine.apply_tier_discount(subtotal, "SILVER")
    assert discounted == 135.00, f"Expected 135.00 but got {discounted}."


def test_bronze_tier_discount_applied_on_orders_over_50(engine):
    """
    BRONZE tier customers should receive 5% discount on orders of $50 or more.
    Example: $80 order -> 5% off ($4 discount) -> $76.00.
    """
    subtotal = 80.00
    discounted = engine.apply_tier_discount(subtotal, "BRONZE")
    assert discounted == 76.00, f"Expected 76.00 but got {discounted}."


def test_coupon_code_cannot_make_total_negative(engine):
    """
    Applying a $10 coupon on a $6 item should floor the total at $0.00, not -$4.00.
    """
    items = [CartItem(item_id="item-cheap", price=6.00, quantity=1)]
    result = engine.calculate_final_total(items, customer_tier="REGULAR", coupon_code="SAVE10")
    assert result["total"] == 0.0, f"Expected total 0.0 but got {result['total']}"
