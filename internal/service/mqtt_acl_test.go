package service

import "testing"

// ACL 规则直接随 JWT 走，EMQX 侧不再为每台设备配规则。这里锁定各角色的
// topic 模板，防止改动签发逻辑时把设备权限收窄或放宽。
func TestMqttACL(t *testing.T) {
	tests := []struct {
		name     string
		clientID string
		deviceID string
		want     []jwtACLEntry
	}{
		{
			name:     "console 服务端收所有设备数据",
			clientID: "console",
			deviceID: "",
			want: []jwtACLEntry{
				{"allow", "all", "device/+/#"},
				{"allow", "all", "pi/+/metrics"},
				{"allow", "all", "sms/+/#"},
			},
		},
		{
			name:     "pi-reporter 只上报自己设备的 metrics",
			clientID: "pi-reporter",
			deviceID: "pi-a1b2",
			want: []jwtACLEntry{
				{"allow", "publish", "pi/pi-a1b2/metrics"},
			},
		},
		{
			name:     "sms-agent 收指令、发事件，都限自己设备",
			clientID: "sms-agent",
			deviceID: "phone-30653d7bd1b46140",
			want: []jwtACLEntry{
				{"allow", "subscribe", "sms/+/collector/cmd"},
				{"allow", "subscribe", "device/phone-30653d7bd1b46140/cmd/#"},
				{"allow", "publish", "device/phone-30653d7bd1b46140/event/#"},
			},
		},
		{
			name:     "未登记角色的设备不发 acl",
			clientID: "unknown-agent",
			deviceID: "dev-x",
			want:     nil,
		},
		{
			name:     "设备没填 device_id 不发 acl",
			clientID: "pi-reporter",
			deviceID: "",
			want:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mqttACL(tt.clientID, tt.deviceID)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d rules, want %d: %+v", len(got), len(tt.want), got)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("rule[%d] = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}
