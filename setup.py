from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="stegolinoPy",
    version="0.1.0",
    author="Your Name",
    author_email="your.email@example.com",
    description="A Python project for stegolino",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/stegolinoPy",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires='>=3.6',
    install_requires=[
        # Add your dependencies here
        # Example:
        # "requests>=2.25.0",
    ],
    entry_points={
        'console_scripts': [
            'stegolinoPy=src.main:main',
        ],
    },
    extras_require={
        'dev': [
            'pytest>=6.0',
            'pytest-cov>=2.10',
        ],
    },
)