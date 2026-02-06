"""
DormMate Server Shutdown Script
Run this to stop the Flask web server when you're done.
"""

import os
import signal
import subprocess
import sys

def find_and_kill_flask():
    """Find and terminate the Flask server process."""
    killed = False
    
    try:
        # Windows: Find processes running on port 5000 (Flask default)
        result = subprocess.run(
            ['netstat', '-ano'],
            capture_output=True,
            text=True,
            shell=True
        )
        
        for line in result.stdout.split('\n'):
            if ':5000' in line and 'LISTENING' in line:
                parts = line.split()
                pid = parts[-1]
                try:
                    # Kill the process
                    subprocess.run(['taskkill', '/F', '/PID', pid], shell=True)
                    print(f"✅ Stopped Flask server (PID: {pid})")
                    killed = True
                except Exception as e:
                    print(f"⚠️ Could not kill process {pid}: {e}")
        
        # Also try to find python processes running main.py
        result = subprocess.run(
            ['wmic', 'process', 'where', "name='python.exe'", 'get', 'processid,commandline'],
            capture_output=True,
            text=True,
            shell=True
        )
        
        for line in result.stdout.split('\n'):
            if 'main.py' in line.lower() or 'flask' in line.lower():
                parts = line.strip().split()
                if parts:
                    pid = parts[-1]
                    if pid.isdigit():
                        try:
                            subprocess.run(['taskkill', '/F', '/PID', pid], shell=True)
                            print(f"✅ Stopped DormMate server (PID: {pid})")
                            killed = True
                        except:
                            pass
                            
    except Exception as e:
        print(f"⚠️ Error finding processes: {e}")
    
    if not killed:
        print("ℹ️ No Flask server found running on port 5000")
        print("   The server may already be stopped.")
    
    return killed


def main():
    print("=" * 50)
    print("🛑 DormMate Server Shutdown")
    print("=" * 50)
    print()
    
    find_and_kill_flask()
    
    print()
    print("👋 Done! You can close this window.")
    print()
    
    # Keep window open briefly so user can see the message
    input("Press Enter to exit...")


if __name__ == "__main__":
    main()
