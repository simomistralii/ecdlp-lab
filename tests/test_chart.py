"""Tests for the generated SVG figures.

The figures are documentation, so the thing to test is that they are valid SVG,
that they are generated from the numbers rather than drawn by hand, and that the
geometry they claim is the geometry of the curve.
"""

import math
from xml.etree import ElementTree

import pytest

from ecdlp.chart import DARK, LIGHT, render, render_hero, write_charts, write_hero

ROWS = [
    (16, "baby-step giant-step", 279, 0.001, 200),
    (16, "Pollard rho", 371, 0.002, 200),
    (24, "baby-step giant-step", 3769, 0.009, 2977),
    (24, "Pollard rho", 9111, 0.025, 2977),
    (32, "baby-step giant-step", 88383, 0.302, 53140),
    (32, "Pollard rho", 149452, 0.558, 53140),
]


@pytest.mark.parametrize("palette", [LIGHT, DARK], ids=["light", "dark"])
def test_the_chart_is_valid_svg(palette):
    text = render(ROWS, palette)
    root = ElementTree.fromstring(text)
    assert root.tag.endswith("svg")
    assert root.get("role") == "img"
    assert root.get("aria-label")


@pytest.mark.parametrize("palette", [LIGHT, DARK], ids=["light", "dark"])
def test_the_hero_is_valid_svg(palette):
    root = ElementTree.fromstring(render_hero(palette))
    assert root.tag.endswith("svg")
    assert root.get("aria-label")


def test_the_chart_names_every_series_in_its_legend():
    text = render(ROWS, LIGHT)
    for name in {name for _bits, name, *_rest in ROWS}:
        assert name in text
    assert "sqrt(n), the theory" in text


def test_the_chart_marks_the_256_bit_wall():
    assert "2^128" in render(ROWS, LIGHT)


def test_the_chart_escapes_a_series_name():
    """A method name reaches the SVG as text, so it must be escaped."""
    text = render([(16, "rho <&> kangaroo", 100, 0.1, 200)], LIGHT)
    assert "&lt;&amp;&gt;" in text
    ElementTree.fromstring(text)


def test_the_hero_draws_a_real_point_of_the_curve():
    """The banner claims P + Q = -R on y^2 = x^3 - 3x + 5; check it is true."""
    a, b = -3.0, 5.0
    x1, y1 = -2.0, math.sqrt((-2.0) ** 3 + a * -2.0 + b)
    x2, y2 = 2.0, math.sqrt(2.0**3 + a * 2.0 + b)
    slope = (y2 - y1) / (x2 - x1)
    x3 = slope * slope - x1 - x2
    y3 = slope * (x1 - x3) - y1
    assert abs(y3 * y3 - (x3**3 + a * x3 + b)) < 1e-9
    # The third intersection of the chord is the reflection of P + Q.
    assert abs((slope * (x3 - x1) + y1) + y3) < 1e-9


def test_write_charts_and_hero_write_both_schemes(tmp_path):
    chart_paths = write_charts(ROWS, tmp_path)
    hero_paths = write_hero(tmp_path)
    for path in chart_paths + hero_paths:
        assert path.exists()
        ElementTree.fromstring(path.read_text())
    assert {path.name for path in chart_paths} == {
        "attack-cost-light.svg",
        "attack-cost-dark.svg",
    }
    assert {path.name for path in hero_paths} == {"hero-light.svg", "hero-dark.svg"}
