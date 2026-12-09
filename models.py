from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
db = SQLAlchemy()

class RFIDTag(db.Model):
    __tablename__ = 'rfid_tags'
    id = db.Column(db.Integer, primary_key=True)
    uid = db.Column(db.String(512), unique=True, nullable=False)
    uid_hash = db.Column(db.String(64), unique=True, nullable=True)
    owner_name = db.Column(db.String(512), nullable=True)
    owner_name_hash = db.Column(db.String(64), nullable=True)
    direction = db.Column(db.String(255), nullable=True)
    direction_hash = db.Column(db.String(64), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    is_temporary = db.Column(db.Boolean, default=False)
    valid_from = db.Column(db.DateTime, nullable=True)
    expires_at = db.Column(db.DateTime, nullable=True)
    inventory_item_id = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.now, nullable=True)

class AccessLog(db.Model):
    __tablename__ = 'access_logs'
    id = db.Column(db.Integer, primary_key=True)
    tag_uid = db.Column(db.String(512), nullable=False)
    tag_uid_hash = db.Column(db.String(64), nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.now)
    access_granted = db.Column(db.Boolean, nullable=False)
    action = db.Column(db.String(255), nullable=False)
    action_hash = db.Column(db.String(64), nullable=True)
    def to_dict(self):
        return {'id': self.id, 'tag_uid': self.tag_uid, 'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S'), 'access_granted': self.access_granted, 'action': self.action}

class InventoryItem(db.Model):
    __tablename__ = 'inventory_items'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(512), nullable=False)
    name_hash = db.Column(db.String(64), nullable=True)
    sku = db.Column(db.String(512), nullable=True)
    sku_hash = db.Column(db.String(64), unique=True, nullable=True)
    quantity = db.Column(db.String(255), nullable=True)
    unit = db.Column(db.String(255), nullable=True)
    location = db.Column(db.String(512), nullable=True)
    destination = db.Column(db.String(512), nullable=True)
    notes = db.Column(db.Text, nullable=True)
    rfid_uid = db.Column(db.String(512), unique=True, nullable=True)
    rfid_uid_hash = db.Column(db.String(64), unique=True, nullable=True)
    out_rfid_uid = db.Column(db.String(512), unique=True, nullable=True)
    out_rfid_uid_hash = db.Column(db.String(64), unique=True, nullable=True)
    status = db.Column(db.String(255), default='IN_WAREHOUSE', nullable=False)
    status_hash = db.Column(db.String(64), nullable=True)
    last_direction = db.Column(db.String(255), nullable=True)
    last_direction_hash = db.Column(db.String(64), nullable=True)
    shipment_id = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.now, nullable=True)
    last_updated = db.Column(db.DateTime, default=datetime.now, onupdate=datetime.now)
    def to_dict(self):
        if self.last_updated:
            return {'id': self.id, 'name': self.name, 'sku': self.sku, 'quantity': self.quantity, 'unit': self.unit, 'location': self.location, 'destination': self.destination, 'notes': self.notes, 'rfid_uid': self.rfid_uid, 'in_rfid_uid': self.rfid_uid, 'out_rfid_uid': self.out_rfid_uid, 'status': self.status, 'last_direction': self.last_direction, 'shipment_id': self.shipment_id, 'created_at': self.created_at.strftime('%Y-%m-%d %H:%M:%S') if self.created_at else None, 'last_updated': self.last_updated.strftime('%Y-%m-%d %H:%M:%S')}
        return {'id': self.id, 'name': self.name, 'sku': self.sku, 'quantity': self.quantity, 'unit': self.unit, 'location': self.location, 'destination': self.destination, 'notes': self.notes, 'rfid_uid': self.rfid_uid, 'in_rfid_uid': self.rfid_uid, 'out_rfid_uid': self.out_rfid_uid, 'status': self.status, 'last_direction': self.last_direction, 'shipment_id': self.shipment_id, 'created_at': self.created_at.strftime('%Y-%m-%d %H:%M:%S') if self.created_at else None, 'last_updated': None}

class InventoryEvent(db.Model):
    __tablename__ = 'inventory_events'
    id = db.Column(db.Integer, primary_key=True)
    inventory_item_id = db.Column(db.Integer, nullable=False, index=True)
    timestamp = db.Column(db.DateTime, default=datetime.now, nullable=False)
    event_type = db.Column(db.String(512), nullable=False)
    event_type_hash = db.Column(db.String(64), nullable=False)
    actor = db.Column(db.String(512), nullable=True)
    actor_hash = db.Column(db.String(64), nullable=True)
    details = db.Column(db.Text, nullable=True)
    details_hash = db.Column(db.String(64), nullable=True)

class UserAccount(db.Model):
    __tablename__ = 'user_accounts'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(512), nullable=False)
    username_hash = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(255), nullable=False, default='OPERATOR')
    role_hash = db.Column(db.String(64), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.now)
    last_login_at = db.Column(db.DateTime, nullable=True)

class Shipment(db.Model):
    __tablename__ = 'shipments'
    id = db.Column(db.Integer, primary_key=True)
    reference = db.Column(db.String(512), nullable=False)
    reference_hash = db.Column(db.String(64), unique=True, nullable=False)
    destination = db.Column(db.String(512), nullable=True)
    carrier = db.Column(db.String(512), nullable=True)
    notes = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(255), nullable=False, default='PLANNED')
    status_hash = db.Column(db.String(64), nullable=True)
    created_by = db.Column(db.String(512), nullable=True)
    created_by_hash = db.Column(db.String(64), nullable=True)
    updated_by = db.Column(db.String(512), nullable=True)
    updated_by_hash = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.now)
    updated_at = db.Column(db.DateTime, default=datetime.now, onupdate=datetime.now)

class SystemSetting(db.Model):
    __tablename__ = 'system_settings'
    id = db.Column(db.Integer, primary_key=True)
    setting_key = db.Column(db.String(512), nullable=False)
    setting_key_hash = db.Column(db.String(64), unique=True, nullable=False)
    setting_value = db.Column(db.String(512), nullable=True)
    setting_value_hash = db.Column(db.String(64), nullable=True)
    updated_at = db.Column(db.DateTime, default=datetime.now, onupdate=datetime.now)

class SecurityAlert(db.Model):
    __tablename__ = 'security_alerts'
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.now)
    tag_uid = db.Column(db.String(512), nullable=False)
    tag_uid_hash = db.Column(db.String(64), nullable=True)
    direction = db.Column(db.String(255), nullable=True)
    direction_hash = db.Column(db.String(64), nullable=True)
    wrong_count = db.Column(db.String(255), nullable=False)
    card_wrong_count = db.Column(db.String(255), nullable=True)
    threshold = db.Column(db.String(255), nullable=False)
    window_seconds = db.Column(db.String(255), nullable=False)
    alert_duration_seconds = db.Column(db.String(255), nullable=True)
    reason = db.Column(db.String(512), nullable=True)

class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.now, nullable=False)
    event_type = db.Column(db.String(512), nullable=False)
    event_type_hash = db.Column(db.String(64), nullable=False)
    actor = db.Column(db.String(512), nullable=False)
    actor_hash = db.Column(db.String(64), nullable=False)
    details = db.Column(db.Text, nullable=True)
    details_hash = db.Column(db.String(64), nullable=True)
    previous_hash = db.Column(db.String(64), nullable=True)
    chain_hash = db.Column(db.String(64), unique=True, nullable=False)
