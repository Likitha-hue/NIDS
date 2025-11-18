import pyshark

# List available interfaces using pyshark
print("Available interfaces from pyshark:")
for iface in pyshark.LiveCapture().interfaces:
    print(iface)

# Or, using tshark directly
import subprocess

def list_interfaces_tshark():
    print("\nAvailable interfaces from tshark command:")
    try:
        result = subprocess.run(["tshark", "-D"], capture_output=True, text=True, check=True)
        print(result.stdout)
    except Exception as e:
        print("Error running tshark -D:", e)

list_interfaces_tshark()
