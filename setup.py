from setuptools import setup, find_packages

setup(
    name="mhealth_apk_analysis",
    version="0.1.0",
    description="Static Android mHealth APK manifest analysis",
    packages=find_packages(include=["mhealth_analysis", "mhealth_analysis.*"]),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Science/Research",
        "Topic :: Scientific/Engineering :: Artificial Intelligence",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    python_requires=">=3.9",
    install_requires=[
        "pandas>=2.0.0",
        "openpyxl>=3.1.0",
        "click>=8.1.0",
    ],
    extras_require={
        "mhealth": [
            "androguard>=4.1.3,<5.0; python_version >= '3.9'",
            "reportlab>=4.2,<6",
        ],
        "dev": [
            "pytest>=7.4.0",
            "pytest-cov>=4.1.0",
            "black>=23.7.0",
            "flake8>=6.1.0",
            "mypy>=1.5.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "mhealth-scan=mhealth_analysis.cli:main",
        ],
    },
)
