"""UIX upgrade (post-PLAN.md) — dark desktop theme with aegisone's design
accents. Desktop audit tools need dark backgrounds for readability and
contrast; this pass keeps that while incorporating aegisone's accent color
system (purple as the second accent) for design alignment.

Run with:  .venv/bin/python -m pytest tests/test_rex_phase18_theme_alignment.py -v
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import rex as rexmod


def test_bg_stays_dark_for_desktop():
    assert rexmod.COLORS["bg"] == "#070708"


def test_bg2_and_bg3_dark_contrast_scale():
    assert rexmod.COLORS["bg2"] == "#0d0d10"
    assert rexmod.COLORS["bg3"] == "#131317"
    assert rexmod.COLORS["bg2"] != rexmod.COLORS["bg"]
    assert rexmod.COLORS["bg2"] != rexmod.COLORS["bg3"]


def test_border_colors_dark_theme_rgba():
    assert rexmod.COLORS["border"] == "rgba(255,255,255,0.1)"
    assert rexmod.COLORS["border2"] == "rgba(255,255,255,0.1)"


def test_text_colors_light_on_dark():
    assert rexmod.COLORS["text"] == "#d4d4d8"
    assert rexmod.COLORS["text2"] == "#9d9d9d"
    assert rexmod.COLORS["text3"] == "#6e6e6e"


def test_accent_includes_aegisone_purple():
    # Bright cyan for dark backgrounds (interactive accents, buttons).
    assert rexmod.COLORS["cyan"] == "#00e5c0"
    # Purple added as aegisone's --accent for future design elements.
    assert rexmod.COLORS["purple"] == "#534AB7"
    # cyan_dim is a darkened hover shade of cyan.
    assert rexmod.COLORS["cyan_dim"] != rexmod.COLORS["cyan"]


def test_severity_triad_legible_on_dark_bg():
    green, orange, red = (
        rexmod.COLORS["green"], rexmod.COLORS["orange"], rexmod.COLORS["red"],
    )
    assert len({green, orange, red}) == 3
    # None of them may collide with the bright cyan interactive accent.
    assert green != rexmod.COLORS["cyan"]
    assert orange != rexmod.COLORS["cyan"]
    assert red != rexmod.COLORS["cyan"]


def test_ui_font_stack_leads_with_platform_face():
    # rex renders in the platform face. 'DM Mono' (the previous lead family) is
    # not installed on stock hosts, and Qt substitutes unknown families
    # silently -- so leading with an absent family meant rendering in an
    # accidental fallback rather than a chosen typeface.
    original_has_qt = rexmod.HAS_QT
    try:
        rexmod.HAS_QT = False
        stack = rexmod._ui_font_stack()
        # No live QApplication in a bare pytest run, so the full ordered list is
        # emitted; the lead family is the platform's own UI face.
        assert stack.endswith("sans-serif")
        lead = stack.split(",")[0].strip().strip("'")
        if rexmod.IS_WIN:
            assert lead == "Segoe UI"
        elif rexmod.IS_MAC:
            assert lead == ".AppleSystemUIFont"
        else:
            assert lead == "Ubuntu"
        # Windows and macOS faces must never appear as a Linux lead.
        if not rexmod.IS_WIN:
            assert "Segoe UI" not in stack
    finally:
        rexmod.HAS_QT = original_has_qt


def test_mono_font_stack_keeps_monospace_last():
    # Scan output and findings are column-aligned; the stack must always end in
    # a generic monospace keyword so alignment survives a missing Ubuntu Mono.
    stack = rexmod._mono_font_stack()
    assert stack.rstrip().endswith("monospace")
    assert "DM Mono" not in stack
    # The lead mono face is the platform's own, so the stack is usable on every
    # OS rather than only where Ubuntu Mono is installed.
    lead = stack.split(",")[0].strip().strip("'")
    expected = ("Consolas" if rexmod.IS_WIN
                else "Menlo" if rexmod.IS_MAC
                else "Ubuntu Mono")
    assert lead == expected


def test_display_font_stack_falls_back_to_ui_stack():
    original_has_qt = rexmod.HAS_QT
    try:
        rexmod.HAS_QT = False
        # Syne is not installed on stock Ubuntu, so display == UI stack.
        assert rexmod._display_font_stack() == rexmod._ui_font_stack()
    finally:
        rexmod.HAS_QT = original_has_qt


def test_ui_font_stack_resolves_to_installed_family():
    """The leading family must actually be installed, not silently substituted.

    This is the regression that mattered: the old stack led with 'DM Mono',
    which is absent here, so Qt substituted a generic default and rex rendered
    in a font nobody chose."""
    import pytest

    pytest.importorskip("PyQt6")
    from PyQt6.QtWidgets import QApplication
    from PyQt6.QtGui import QFontDatabase, QFontInfo, QFont

    app = QApplication.instance() or QApplication([])
    lead = rexmod._ui_font_stack().split(",")[0].strip().strip("'")
    if lead not in QFontDatabase.families():
        pytest.skip(f"{lead} not installed on this host")
    assert QFontInfo(QFont(lead)).family() == lead
