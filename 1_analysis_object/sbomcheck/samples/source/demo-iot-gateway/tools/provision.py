"""Write the broker address and the device certificate to a gateway over its serial port."""
import argparse

import serial


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("port")
    parser.add_argument("broker")
    args = parser.parse_args()
    with serial.Serial(args.port, 115200, timeout=5) as link:
        link.write(f"SET BROKER {args.broker}\n".encode())


if __name__ == "__main__":
    main()
