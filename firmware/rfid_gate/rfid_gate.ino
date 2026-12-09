#include <SPI.h>
#include <MFRC522.h>
#include <Servo.h>

// ===== RFID Readers =====
#define SS_PIN_IN 10
#define SS_PIN_OUT 2
#define RST_PIN 9

MFRC522 rfidIn(SS_PIN_IN, RST_PIN);
MFRC522 rfidOut(SS_PIN_OUT, RST_PIN);

Servo gateServo;

// ===== Pins =====
#define SERVO_PIN 3
#define GREEN_LED 5
#define RED_LED 6
#define BUZZER_PIN 7

// ===== Servo Positions =====
#define GATE_CLOSED 0
#define GATE_OPEN 70
#define SERVER_TIMEOUT_MS 3000
#define FIRMWARE_VERSION "1.0.2"
#define DEFAULT_ALERT_DURATION_SECONDS 5
#define MIN_ALERT_DURATION_SECONDS 1
#define MAX_ALERT_DURATION_SECONDS 60
#define DIAGNOSTIC_READER_TIMEOUT_MS 30000UL

int alertDurationSeconds = DEFAULT_ALERT_DURATION_SECONDS;
bool maintenanceMode = false;
bool maintenanceBlinkState = false;
unsigned long lastMaintenanceBlinkAt = 0;
bool diagnosticReaderMode = false;
String diagnosticReaderDirection = "";
unsigned long diagnosticReaderStartedAt = 0;

// ==================================================

void setup() {
    Serial.begin(9600);

    pinMode(SS_PIN_IN, OUTPUT);
    pinMode(SS_PIN_OUT, OUTPUT);
    deselectReaders();

    SPI.begin();

    deselectReaders();
    rfidIn.PCD_Init();
    delay(50);
    deselectReaders();
    rfidOut.PCD_Init();
    delay(50);
    deselectReaders();

    gateServo.attach(SERVO_PIN);
    gateServo.write(GATE_CLOSED);

    pinMode(GREEN_LED, OUTPUT);
    pinMode(RED_LED, OUTPUT);
    pinMode(BUZZER_PIN, OUTPUT);

    Serial.println("System Ready");
    Serial.print("RFID_GATE_FW:");
    Serial.println(FIRMWARE_VERSION);
    printReaderVersions();
}

// ==================================================
// PRINT UID TO SERIAL
// ==================================================

void printUID(byte *uid, byte length) {
    for (byte i = 0; i < length; i++) {
        if (uid[i] < 0x10) Serial.print("0");
        Serial.print(uid[i], HEX);
        if (i < length - 1) Serial.print(":");
    }
}

// ==================================================

void loop() {
    handleServerControlCommand();
    updateMaintenanceIndicators();

    if (maintenanceMode) {
        return;
    }

    if (diagnosticReaderMode) {
        handleDiagnosticReaderMode();
        return;
    }

    // IN Reader
    if (readCardFromReader(rfidIn, SS_PIN_OUT)) {
        handleScan(rfidIn, "IN");
    }

    // OUT Reader
    if (readCardFromReader(rfidOut, SS_PIN_IN)) {
        handleScan(rfidOut, "OUT");
    }
}

// ==================================================
// SERVER CONTROL TEST COMMANDS
// ==================================================

void setMaintenanceMode(bool enabled) {
    maintenanceMode = enabled;
    maintenanceBlinkState = false;
    lastMaintenanceBlinkAt = 0;
    noTone(BUZZER_PIN);
    digitalWrite(GREEN_LED, LOW);
    digitalWrite(RED_LED, LOW);
    Serial.println(enabled ? "MAINTENANCE MODE ON" : "MAINTENANCE MODE OFF");
}

void deselectReaders() {
    digitalWrite(SS_PIN_IN, HIGH);
    digitalWrite(SS_PIN_OUT, HIGH);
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

void printReaderVersion(const char *label, MFRC522 &reader) {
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

void printReaderVersions() {
    printReaderVersion("IN", rfidIn);
    printReaderVersion("OUT", rfidOut);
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
    int requestedDuration = DEFAULT_ALERT_DURATION_SECONDS;
    int separator = command.indexOf(':');

    if (separator >= 0) {
        int parsedDuration = command.substring(separator + 1).toInt();
        if (parsedDuration > 0) {
            requestedDuration = parsedDuration;
        }
    }

    alertDurationSeconds = constrain(
        requestedDuration,
        MIN_ALERT_DURATION_SECONDS,
        MAX_ALERT_DURATION_SECONDS
    );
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

void handleServerControlCommand() {
    if (Serial.available() <= 0) {
        return;
    }

    String command = Serial.readStringUntil('\n');
    command.trim();
    command.toUpperCase();

    if (command == "PING") {
        Serial.println("SERVER COMMAND: PING");
        Serial.println("PONG");
        Serial.print("RFID_GATE_FW:");
        Serial.println(FIRMWARE_VERSION);
        printReaderVersions();
        testFeedback();
        return;
    }

    if (command == "OPEN") {
        Serial.println("SERVER COMMAND: OPEN");
        Serial.println("DIAGNOSTIC OPEN STARTED");
        openGate();
        Serial.println("DIAGNOSTIC OPEN FINISHED");
        return;
    }

    if (command == "DENY") {
        Serial.println("SERVER COMMAND: DENY");
        Serial.println("DIAGNOSTIC DENY STARTED");
        deniedAccess();
        Serial.println("DIAGNOSTIC DENY FINISHED");
        return;
    }

    if (command == "DIAG_IN" || command == "DIAGNOSTIC_IN") {
        Serial.println("SERVER COMMAND: DIAG_IN");
        startDiagnosticReader("IN");
        return;
    }

    if (command == "DIAG_OUT" || command == "DIAGNOSTIC_OUT") {
        Serial.println("SERVER COMMAND: DIAG_OUT");
        startDiagnosticReader("OUT");
        return;
    }

    if (command == "VERSION") {
        Serial.print("RFID_GATE_FW:");
        Serial.println(FIRMWARE_VERSION);
        printReaderVersions();
        return;
    }

    if (command == "MAINTENANCE_ON" || command == "MAINTENANCE") {
        Serial.print("SERVER COMMAND: ");
        Serial.println(command);
        setMaintenanceMode(true);
        return;
    }

    if (command == "MAINTENANCE_OFF") {
        Serial.print("SERVER COMMAND: ");
        Serial.println(command);
        setMaintenanceMode(false);
        return;
    }

    if (command.startsWith("ALERT")) {
        Serial.print("SERVER COMMAND: ");
        Serial.println(command);
        Serial.println("ALERT TEST STARTED");
        setAlertDurationFromCommand(command);
        securityAlert(alertDurationSeconds);
        Serial.println("ALERT TEST FINISHED");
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

void handleDiagnosticReaderMode() {
    if (millis() - diagnosticReaderStartedAt > DIAGNOSTIC_READER_TIMEOUT_MS) {
        Serial.println("DIAGNOSTIC READER TIMEOUT");
        finishDiagnosticReader();
        return;
    }

    if (diagnosticReaderDirection == "IN") {
        if (readCardFromReader(rfidIn, SS_PIN_OUT)) {
            handleDiagnosticReaderScan(rfidIn, "IN");
        }
        return;
    }

    if (diagnosticReaderDirection == "OUT") {
        if (readCardFromReader(rfidOut, SS_PIN_IN)) {
            handleDiagnosticReaderScan(rfidOut, "OUT");
        }
        return;
    }

    finishDiagnosticReader();
}

// ==================================================
// SERVER-SIDE AUTHORIZATION
// ==================================================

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
        Serial.println("] CARD ENROLLED BY SERVER");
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
        deniedAccess();
    }

    reader.PICC_HaltA();
    reader.PCD_StopCrypto1();
    deselectReaders();
}

String waitForServerDecision() {
    unsigned long startTime = millis();

    while (millis() - startTime < SERVER_TIMEOUT_MS) {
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

// ==================================================
// ULTRA SMOOTH GATE MOVEMENT WITH EASING
// ==================================================

void ensureGateServoAttached() {
    if (!gateServo.attached()) {
        gateServo.attach(SERVO_PIN);
        delay(80);
    }
}

void moveServoSmooth(int from, int to, int stepDelay) {
    ensureGateServoAttached();

    int steps = abs(to - from) * 2; // double the steps (0.5° per step)
    int direction = (to > from) ? 1 : -1;

    for (int i = 0; i <= steps; i++) {
        float t = (float)i / steps;
        float easedT = (1 - cos(t * PI)) / 2.0;
        int pos = from + direction * round(easedT * abs(to - from));

        gateServo.write(pos);
        delay(stepDelay);
    }
}

void openGate() {
    if (maintenanceMode) {
        return;
    }

    digitalWrite(GREEN_LED, HIGH);

    tone(BUZZER_PIN, 1000);
    delay(150);
    noTone(BUZZER_PIN);

    moveServoSmooth(GATE_CLOSED, GATE_OPEN, 12);
    delay(5000);
    moveServoSmooth(GATE_OPEN, GATE_CLOSED, 12);

    digitalWrite(GREEN_LED, LOW);
}

// ==================================================

void deniedAccess() {
    if (maintenanceMode) {
        return;
    }

    digitalWrite(RED_LED, HIGH);

    for (int i = 0; i < 2; i++) {
        tone(BUZZER_PIN, 500);
        delay(180);
        noTone(BUZZER_PIN);
        delay(120);
    }

    digitalWrite(RED_LED, LOW);
}

// ==================================================

void testFeedback() {
    if (maintenanceMode) {
        return;
    }

    digitalWrite(GREEN_LED, HIGH);
    tone(BUZZER_PIN, 1500);
    delay(90);
    noTone(BUZZER_PIN);
    delay(70);
    tone(BUZZER_PIN, 1800);
    delay(90);
    noTone(BUZZER_PIN);
    digitalWrite(GREEN_LED, LOW);
}

// ==================================================

void securityAlert(int durationSeconds) {
    if (maintenanceMode) {
        return;
    }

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

// ==================================================

void enrollmentFeedback() {
    if (maintenanceMode) {
        return;
    }

    digitalWrite(GREEN_LED, HIGH);
    tone(BUZZER_PIN, 1200);
    delay(120);
    noTone(BUZZER_PIN);
    delay(120);
    tone(BUZZER_PIN, 1400);
    delay(120);
    noTone(BUZZER_PIN);
    digitalWrite(GREEN_LED, LOW);
}

// ==================================================
