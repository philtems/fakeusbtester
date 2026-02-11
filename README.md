FakeUSBtester

Linux USB storage tester with advanced fraud detection. Verify if your USB drives, SD cards, or other storage devices have the advertised capacity and detect fake memory scams.
Features

    Write testing - Fill storage with verifiable patterned data

    Fraud detection - Identify capacity fraud, looping, and memory controller issues

    Detailed analysis - Survival rate, real capacity estimation, fraud pattern recognition

    MAX mode - Test using all available space with configurable safety margin

    Multi-file support - Automatically splits large tests into 1GB files

    Root not required - Works without privileges (cache clearing needs root)

    ESC/Ctrl+C interrupt - Graceful interruption at any time

Installation from source

git clone https://github.com/philtems/fakeusbtester.git
cd fakeusbtester
cargo build --release
sudo cp target/release/fakeusbtester /usr/local/bin/


Usage

Basic usage - test a mounted USB drive:

fakeusbtester /media/usb/testfile.dat

Specify exact size:

fakeusbtester /media/usb/testfile.dat 32G

Quick verification only:

fakeusbtester -v /media/usb/testfile.dat

Command line options

Usage: fakeusbtester [OPTIONS] [FILE_PATH] [SIZE]

Arguments:
  [FILE_PATH]  Output file path [default: testfile.dat]
  [SIZE]       Size to test (e.g., 4G, 2M, 1T) or MAX to fill all available space [default: MAX]

Options:
  -s, --skip-verify     Skip verification after writing
  -k, --keep-files      Keep test files after execution
  -v, --verify-only     Verification only mode (don't write new files)
      --no-color        Disable colors in output
  -q, --quick           Quick test mode (less detailed analysis)
  -f, --force           Force writing even if disk space is low
  -m, --safety-margin <SAFETY_MARGIN>
                        Safety margin percentage for MAX mode (1-100%, default: 99%)
  -h, --help            Print help
  -V, --version         Print version

How it works

    Write phase: Creates test files containing blocks with unique sequential numbers XORed with a mask

    Verification phase: Reads back all blocks and checks for:

        Missing blocks

        Duplicate blocks (key indicator of capacity fraud)

        Pattern consistency

    Fraud analysis: Calculates survival rate, estimates real capacity, identifies common fraud patterns

Fraud detection levels
Level	Survival rate	Interpretation
Genuine	≥99.9%	Authentic storage
Suspicious	95-99.9%	Minor issues, possible cache interference
Moderate fraud	50-95%	Capacity exaggerated
Severe fraud	1-50%	Fake capacity detected
Total fraud	<1%	Completely fake, severe looping
Examples
Test a suspicious 64GB USB drive
bash

$ fakeusbtester /media/phil/USB/test.dat 64G

Total size to write: 61.44 GB
Creating 62 file(s)...

[...]

FRAUD ANALYSIS REPORT
  Blocks written: 60.00M (60.00M)
  Unique blocks found: 32.01M (32.01M)
  Survival rate: 53.3482%

CAPACITIES
  Total written: 61.44 GB
  Unique capacity: 32.78 GB
  Estimated real capacity: 32.00 GB
  Fraud percentage: 47.9%

FRAUD LEVEL: MODERATE FRAUD - Capacity likely exaggerated

Quick verification only
bash

$ fakeusbtester -v /media/phil/USB/test_1.dat

Verifying 62 file(s)...

[...]

FRAUD LEVEL: GENUINE - Storage device appears authentic

License

GPL-3.0 License

Philippe TEMESI - https://www.tems.be
Project website

https://www.tems.be/content/view.php?slug=fakeusbtester-697605bdc257a
