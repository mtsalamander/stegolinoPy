"""Packaging for netprobe.

What it is for:
    Builds and installs the package; declares the console entry points
    (netprobe CLI, netprobe-gui, netprobe-flow) and Python compatibility.

Flow:
    `python -m build` -> sdist/wheel; `pip install .` -> console scripts
    wired to netprobe.cli.main, netprobe.gui.main, netprobe.gui_flow.main.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Last updated   : 2026-12-09
# Project        : netprobe
# Repository     : https://github.com/mtsalamander/stegolinoPy
# ------------------------------------------------------------------------------

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="netprobe",
    version="0.1.0",
    author="mtsalamander",
    author_email="",
    description="A modular network scanner",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/mtsalamander/stegolinoPy",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.10",
    install_requires=[],
    entry_points={
        "console_scripts": [
            "netprobe=netprobe.cli:main",
            "netprobe-gui=netprobe.gui:main",
            "netprobe-flow=netprobe.gui_flow:main",
        ],
    },
    extras_require={
        "dev": [
            "pytest>=7.0",
            "pytest-asyncio>=0.21",
            # Only needed to regenerate the tutorial images (docs/make_images.py).
            "Pillow>=10.0",
        ],
    },
)