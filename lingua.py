"""Italiano (predefinito) o inglese: --en oppure SPIEGA_ERRORE_LANG=en."""

import os

import errori
import regole_sicurezza


def inglese():
    return os.environ.get("SPIEGA_ERRORE_LANG", "").strip().lower() == "en"


def t(italiano, english):
    return english if inglese() else italiano


def spiegazioni():
    if inglese():
        import errori_en

        return errori_en.SPIEGAZIONI
    return errori.SPIEGAZIONI


def regole():
    if inglese():
        import regole_sicurezza_en

        return regole_sicurezza_en.REGOLE
    return regole_sicurezza.REGOLE
