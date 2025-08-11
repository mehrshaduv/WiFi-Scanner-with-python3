# WiFi-Scanner-with-python3
This project was created to scan the Wi-Fi network, which can monitor all nearby Wi-Fi networks for you | MehrshadUV

In the config section of the project, you must replace the name of the interface and the names of the files you want to save:

<img width="417" height="158" alt="1" src="https://github.com/user-attachments/assets/3f0ce019-5856-4eeb-af37-0c0be91be12a" />

Follow the instructions below to install the required libraries:
```bash
sudo apt update
sudo apt install python3-pip aircrack-ng
pip install scapy rich requests
```

To run the program correctly, you must set your wireless network card to monitor mode:
```bash
sudo ip link set wlan0 down
sudo iwconfig wlan0 mode monitor
sudo ip link set wlan0 up
```

You can use a tool called airmon-ng for example:
```bash
airmon-ng start wlan0
wlan0 --> interface 
```

# RUN:
```python
sudo python3 wifi_scanner.py
```

<img width="1024" height="768" alt="22" src="https://github.com/user-attachments/assets/8fb5c156-6911-4e84-99fc-3a35119e67bb" />

