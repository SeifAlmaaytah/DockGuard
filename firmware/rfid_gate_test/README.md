# DockGuard test sketch

Flash `rfid_gate_test.ino` when you want to test the website connection, buzzer, LEDs, servo, firmware warning popup, and both RFID readers without changing the production sketch.

## Arduino IDE setup

1. Install the `MFRC522` library by Miguel Balboa.
2. Use the built-in `Servo` library.
3. Select your Arduino board and COM port.
4. Open `rfid_gate_test.ino`.
5. Upload at the normal `9600` baud website setting.

## Default behavior

The sketch intentionally reports firmware `1.0.1` by default so the website shows the Arduino update warning and sends the board warning buzzer.

After testing that warning, change this line near the top of the sketch:

```cpp
#define TEST_FIRMWARE_MISMATCH 1
```

to:

```cpp
#define TEST_FIRMWARE_MISMATCH 0
```

Then upload again. The board will report the expected firmware version.

## Pin map

| Part | Pin |
| --- | --- |
| IN RFID SDA/SS | 10 |
| OUT RFID SDA/SS | 2 |
| RFID RST | 9 |
| SG90 signal | 3 |
| Green LED | 5 |
| Red LED | 6 |
| Buzzer | 7 |

## Website tests supported

- Connection test: replies to `PING` with `PONG`.
- Firmware check: prints `RFID_GATE_FW:<version>`.
- Reader diagnostics: supports `DIAG_IN` and `DIAG_OUT`.
- Gate test: supports `OPEN`.
- Denied feedback test: supports `DENY`.
- Alert buzzer test: supports `ALERT` and `ALERT:<seconds>`.
- Maintenance mode: supports `MAINTENANCE_ON` and `MAINTENANCE_OFF`.
