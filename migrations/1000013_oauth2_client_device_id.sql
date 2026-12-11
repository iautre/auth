-- 给 client 加设备标识，用于 MQTT 授权。
--
-- 起因：EMQX 的 topic 用设备 id（device/phone-xxx/cmd/#、pi/{id}/metrics），
-- 与 MQTT 的 clientid、username 都不是同一个值。授权规则无法用 ${clientid}
-- 拼出这些 topic，只能由 auth 把设备 id 随 token 下发：签发时写进 JWT 的
-- client_attrs.device_id，EMQX 侧用 ${client_attrs.device_id} 组装。
--
-- 空串表示该 client 不参与 MQTT 设备授权（人用客户端、console 等）。
ALTER TABLE public.auth_oauth2_client ADD COLUMN device_id varchar NOT NULL DEFAULT '';

COMMENT ON COLUMN public.auth_oauth2_client.device_id IS '设备标识，写入 JWT 的 client_attrs.device_id；空表示不用于 MQTT 授权';
