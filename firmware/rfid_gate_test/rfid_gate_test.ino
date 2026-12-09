#include <SPI.h>
#include <MFRC522.h>
#include <Servo.h>

/*
  DockGuard - Arduino test sketch

  Purpose:
  - Test the website connection, firmware warning popup, buzzer alert, LEDs,
    SG90 servo, and both RFID readers without touching the production sketch.
  - Default behavior intentionally reports an older firmware version so the
    website warning popup and buzzer can be tested.

  After testing the warning popup, set TEST_FIRMWARE_MISMATCH to 0.
*/

// ===== Test behavior =====
#define EXPECTED_FIRMWARE_VERSION "1.0.2"
#define TEST_FIRMWARE_MISMATCH 1

#if TEST_FIRMWARE_MISMATCH
  #define FIRMWARE_VERSION "1.0.1"
#else
  #define FIRMWARE_VERSION EXPECTED_FIRMWARE_VERSION
#endif

// ===== RFID readers =====
#define SS_PIN_IN 10
#define SS_PIN_OUT 2
#define RST_PIN 9

MFRC522 rfidIn(SS_PIN_IN, RST_PIN);
MFRC522 rfidOut(SS_PIN_OUT, RST_PIN);

// ===== Gate hardware =====
#define SERVO_PIN 3
#define GREEN_LED 5
#define RED_LED 6
#define BUZZER_PIN 7

#define GATE_CLOSED 0
#define GATE_OPEN 70

#define SERVER_TIMEOUT_MS 3000UL
#define DIAGNOSTIC_READER_TIMEOUT_MS 30000UL
#define DEFAULT_ALERT_DURATION_SECONDS 5
#define MIN_ALERT_DURATION_SECONDS 1
#define MAX_ALERT_DURATION_SECONDS 60

Servo gateServo;

bool maintenanceMode = false;
bool maintenanceBlinkState = false;
bool diagnosticReaderMode = false;
String diagnosticReaderDirection = "";
unsigned long lastMaintenanceBlinkAt = 0;
unsigned long diagnosticReaderStartedAt = 0;
int alertDurationSeconds = DEFAULT_ALERT_DURATION_SECONDS;

void setup() {
    Serial.begin(9600);

    pinMode(SS_PIN_IN, OUTPUT);
    pinMode(SS_PIN_OUT, OUTPUT);
    deselectReaders();

    SPI.begin();
    rfidIn.PCD_Init();
    delay(50);
    rfidOut.PCD_Init();
    delay(50);
    deselectReaders();

    gateServo.attach(SERVO_PIN);
    gateServo.write(GATE_CLOSED);

    pinMode(GREEN_LED, OUTPUT);
    pinMode(RED_LED, OUTPUT);
    pinMode(BUZZER_PIN, OUTPUT);

    digitalWrite(GREEN_LED, LOW);
    digitalWrite(RED_LED, LOW);
    noTone(BUZZER_PIN);

    Serial.println("DockGuard test sketch ready");
    reportFirmware();
    reportReaderVersions();
    connectedFeedback();
}

void loop() {
    handleServerCommand();
    updateMaintenanceIndicators();

    if (maintenanceMode) {
        return;
    }

    if (diagnosticReaderMode) {
        handleDiagnosticReaderMode();
        return;
    }

    if (readCardFromReader(rfidIn, SS_PIN_OUT)) {
        handleScan(rfidIn, "IN");
    }

    if (readCardFromReader(rfidOut, SS_PIN_IN)) {
        handleScan(rfidOut, "OUT");
    }
}

void deselectReaders() {
    digitalWrite(SS_PIN_IN, HIGH);
    digitalWrite(SS_PIN_OUT, HIGH);
}

void reportFirmware() {
    Serial.print("RFID_GATE_FW:");
    Serial.println(FIRMWARE_VERSION);
}

void reportReaderVersion(const char *label, MFRC522 &reader) {
    deselectReaders();
    byte version = reader.PCD_ReadRegister(MFRC522::VersionReg);
    deselectReaders();

    Serial.print("RFID_");
    Serial.print(label);
    Serial.print("_VERSION:0x");
    if (version < 0x10) {
        Serial.print("0");
    }
    Serial.println(version, HEX);
}

void reportReaderVersions() {
    reportReaderVersion("IN", rfidIn);
    reportReaderVersion("OUT", rfidOut);
}

void printUID(byte *uid, byte length) {
    for (byte i = 0; i < length; i++) {
        if (uid[i] < 0x10) {
            Serial.print("0");
        }
        Serial.print(uid[i], HEX);
        if (i < length - 1) {
            Serial.print(":");
        }
    }
}

bool readCardFromReader(MFRC522 &reader, byte inactiveSSPin) {
    digitalWrite(inactiveSSPin, HIGH);
    delayMicroseconds(8);

    if (!reader.PICC_IsNewCardPresent()) {
        deselectReaders();
        return false;
    }

    digitalWrite(inactiveSSPin, HIGH);
    delayMicroseconds(8);

    if (!reader.PICC_ReadCardSerial()) {
        deselectReaders();
        return false;
    }

    deselectReaders();
    return true;
}

void handleServerCommand() {
    if (Serial.available() <= 0) {
        return;
    }

    String command = Serial.readStringUntil('\n');
    command.trim();
    command.toUpperCase();

    if (command.length() == 0) {
        return;
    }

    Serial.print("SERVER COMMAND: ");
    Serial.println(command);

    if (command == "PING") {
        Serial.println("PONG");
        reportFirmware();
        reportReaderVersions();
        connectedFeedback();
        return;
    }

    if (command == "VERSION") {
        reportFirmware();
        reportReaderVersions();
        return;
    }

    if (command == "OPEN") {
        openGate();
        return;
    }

    if (command == "DENY") {
        deniedFeedback();
        return;
    }

    if (command == "ENROLL") {
        enrollmentFeedback();
        return;
    }

    if (command == "DIAG_IN" || command == "DIAGNOSTIC_IN") {
        startDiagnosticReader("IN");
        return;
    }

    if (command == "DIAG_OUT" || command == "DIAGNOSTIC_OUT") {
        startDiagnosticReader("OUT");
        return;
    }

    if (command == "MAINTENANCE_ON" || command == "MAINTENANCE") {
        setMaintenanceMode(true);
        return;
    }

    if (command == "MAINTENANCE_OFF") {
        setMaintenanceMode(false);
        return;
    }

    if (command.startsWith("ALERT")) {
        setAlertDurationFromCommand(command);
        securityAlert(alertDurationSeconds);
        return;
    }

    if (command.startsWith("SIM_IN")) {
        simulateScan("IN", simulatedUidFromCommand(command, "2C:C5:69:05"));
        return;
    }

    if (command.startsWith("SIM_OUT")) {
        simulateScan("OUT", simulatedUidFromCommand(command, "59:BE:6F:05"));
        return;
    }
}

String simulatedUidFromCommand(String command, const char *fallbackUid) {
    int separator = command.indexOf(':');
    if (separator < 0) {
        return String(fallbackUid);
    }
    String uid = command.substring(separator + 1);
    uid.trim();
    return uid.length() > 0 ? uid : String(fallbackUid);
}

void simulateScan(const char *direction, String uid) {
    Serial.print("[");
    Serial.print(direction);
    Serial.print("] Card UID: ");
    Serial.println(uid);
}

void handleScan(MFRC522 &reader, const char *direction) {
    Serial.print("[");
    Serial.print(direction);
    Serial.print("] Card UID: ");
    printUID(reader.uid.uidByte, reader.uid.size);
    Serial.println();

    String decision = waitForServerDecision();

    if (decision == "OPEN") {
        Serial.print("[");
        Serial.print(direction);
        Serial.println("] ACCESS GRANTED BY SERVER");
        openGate();
    } else if (decision == "ENROLL") {
        Serial.print("[");
        Serial.print(direction);
        Serial.println("] CARD READ BY SERVER");
        enrollmentFeedback();
    } else if (decision == "ALERT") {
        Serial.print("[");
        Serial.print(direction);
        Serial.println("] SECURITY ALERT BY SERVER");
        securityAlert(alertDurationSeconds);
    } else if (decision == "MAINTENANCE") {
        Serial.print("[");
        Serial.print(direction);
        Serial.println("] MAINTENANCE MODE BY SERVER");
        setMaintenanceMode(true);
    } else {
        Serial.print("[");
        Serial.print(direction);
        Serial.println("] ACCESS DENIED BY SERVER");
        deniedFeedback();
    }

    reader.PICC_HaltA();
    reader.PCD_StopCrypto1();
    deselectReaders();
}

String waitForServerDecision() {
    unsigned long startedAt = millis();

    while (millis() - startedAt < SERVER_TIMEOUT_MS) {
        if (Serial.available() > 0) {
            String command = Serial.readStringUntil('\n');
            command.trim();
            command.toUpperCase();

            Serial.print("SERVER COMMAND: ");
            Serial.println(command);

            if (command == "OPEN") return "OPEN";
            if (command == "DENY") return "DENY";
            if (command == "ENROLL") return "ENROLL";
            if (command == "MAINTENANCE") return "MAINTENANCE";
            if (command.startsWith("ALERT")) {
                setAlertDurationFromCommand(command);
                return "ALERT";
            }
        }
    }

    Serial.println("SERVER TIMEOUT");
    return "DENY";
}

void startDiagnosticReader(String direction) {
    diagnosticReaderMode = true;
    diagnosticReaderDirection = direction;
    diagnosticReaderStartedAt = millis();

    Serial.print("DIAGNOSTIC ");
    Serial.print(direction);
    Serial.println(" READER READY");
}

void finishDiagnosticReader() {
    diagnosticReaderMode = false;
    diagnosticReaderDirection = "";
    diagnosticReaderStartedAt = 0;
}

void handleDiagnosticReaderMode() {
    if (millis() - diagnosticReaderStartedAt > DIAGNOSTIC_READER_TIMEOUT_MS) {
        Serial.println("DIAGNOSTIC READER TIMEOUT");
        finishDiagnosticReader();
        return;
    }

    if (diagnosticReaderDirection == "IN" && readCardFromReader(rfidIn, SS_PIN_OUT)) {
        handleDiagnosticReaderScan(rfidIn, "IN");
        return;
    }

    if (diagnosticReaderDirection == "OUT" && readCardFromReader(rfidOut, SS_PIN_IN)) {
        handleDiagnosticReaderScan(rfidOut, "OUT");
        return;
    }
}

void handleDiagnosticReaderScan(MFRC522 &reader, const char *direction) {
    Serial.print("[");
    Serial.print(direction);
    Serial.print("] DIAGNOSTIC CARD UID: ");
    printUID(reader.uid.uidByte, reader.uid.size);
    Serial.println();

    enrollmentFeedback();
    reader.PICC_HaltA();
    reader.PCD_StopCrypto1();
    finishDiagnosticReader();
}

void setMaintenanceMode(bool enabled) {
    maintenanceMode = enabled;
    maintenanceBlinkState = false;
    lastMaintenanceBlinkAt = 0;
    noTone(BUZZER_PIN);
    digitalWrite(GREEN_LED, LOW);
    digitalWrite(RED_LED, LOW);

    Serial.println(enabled ? "MAINTENANCE MODE ON" : "MAINTENANCE MODE OFF");
}

void updateMaintenanceIndicators() {
    if (!maintenanceMode) {
        return;
    }

    unsigned long now = millis();
    if (lastMaintenanceBlinkAt == 0 || now - lastMaintenanceBlinkAt >= 2000UL) {
        lastMaintenanceBlinkAt = now;
        maintenanceBlinkState = !maintenanceBlinkState;
        digitalWrite(GREEN_LED, maintenanceBlinkState ? HIGH : LOW);
        digitalWrite(RED_LED, maintenanceBlinkState ? LOW : HIGH);
        noTone(BUZZER_PIN);
    }
}

void setAlertDurationFromCommand(String command) {
    int duration = DEFAULT_ALERT_DURATION_SECONDS;
    int separator = command.indexOf(':');

    if (separator >= 0) {
        int parsed = command.substring(separator + 1).toInt();
        if (parsed > 0) {
            duration = parsed;
        }
    }

    alertDurationSeconds = constrain(duration, MIN_ALERT_DURATION_SECONDS, MAX_ALERT_DURATION_SECONDS);
}

void connectedFeedback() {
    digitalWrite(GREEN_LED, HIGH);
    tone(BUZZER_PIN, 1400);
    delay(70);
    noTone(BUZZER_PIN);
    delay(60);
    tone(BUZZER_PIN, 1800);
    delay(90);
    noTone(BUZZER_PIN);
    digitalWrite(GREEN_LED, LOW);
}

void enrollmentFeedback() {
    digitalWrite(GREEN_LED, HIGH);
    tone(BUZZER_PIN, 1200);
    delay(100);
    noTone(BUZZER_PIN);
    delay(90);
    tone(BUZZER_PIN, 1500);
    delay(110);
    noTone(BUZZER_PIN);
    digitalWrite(GREEN_LED, LOW);
}

void deniedFeedback() {
    digitalWrite(RED_LED, HIGH);

    for (int i = 0; i < 2; i++) {
        tone(BUZZER_PIN, 460);
        delay(160);
        noTone(BUZZER_PIN);
        delay(100);
    }

    digitalWrite(RED_LED, LOW);
}

void securityAlert(int durationSeconds) {
    unsigned long startedAt = millis();
    unsigned long durationMs = (unsigned long)constrain(
        durationSeconds,
        MIN_ALERT_DURATION_SECONDS,
        MAX_ALERT_DURATION_SECONDS
    ) * 1000UL;

    while (millis() - startedAt < durationMs) {
        digitalWrite(RED_LED, HIGH);
        tone(BUZZER_PIN, 950);
        delay(120);
        noTone(BUZZER_PIN);
        digitalWrite(RED_LED, LOW);
        delay(80);

        digitalWrite(RED_LED, HIGH);
        tone(BUZZER_PIN, 350);
        delay(220);
        noTone(BUZZER_PIN);
        digitalWrite(RED_LED, LOW);
        delay(120);
    }
}

void openGate() {
    digitalWrite(GREEN_LED, HIGH);
    tone(BUZZER_PIN, 1000);
    delay(130);
    noTone(BUZZER_PIN);

    moveServoSmooth(GATE_CLOSED, GATE_OPEN, 12);
    delay(1500);
    moveServoSmooth(GATE_OPEN, GATE_CLOSED, 12);

    digitalWrite(GREEN_LED, LOW);
}

void moveServoSmooth(int from, int to, int stepDelay) {
    int step = from < to ? 1 : -1;

    for (int pos = from; pos != to; pos += step) {
        gateServo.write(pos);
        delay(stepDelay);
    }

    gateServo.write(to);
}
