-- 与 PG 的 1000013 等价：client 加设备标识，供 JWT 的 client_attrs.device_id 下发。
-- 存量行为空串，表示不参与 MQTT 设备授权。
ALTER TABLE auth_oauth2_client ADD COLUMN device_id TEXT NOT NULL DEFAULT '';
