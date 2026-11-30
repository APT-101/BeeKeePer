package db

import (
	"encoding/json"

)

// mobile_commands —— DroidBridge 命令队列。
//
// 设计动机：WS 长连接反连在远程设备（模拟器/跨网段真机）上反复被设备 OS
// 或网络中间层切断（40s 空闲超时/背压/进程管理），改为 HTTP 轮询命令队列
// ——设备端每 N 秒 poll 一次取回待执行命令，执行后 POST result 回传。
// 无长连接可断，无"掉线"概念，NAT/防火墙/进程管理全部不再影响。
//
// 状态机：pending → (device poll) executing → (device post) done | failed
// 超时回收：executing 超过 120s 未回结果 → 改回 pending 重派（幂等由调用方保证）。

const mobileCommandsSchema = `
CREATE TABLE IF NOT EXISTS mobile_commands (
    id           BIGSERIAL PRIMARY KEY,
    device_id    TEXT,
    task_id      BIGINT,
    cmd          JSONB NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    result       JSONB,
    error        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    claimed_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_mc_device_status ON mobile_commands(device_id, status);
CREATE INDEX IF NOT EXISTS idx_mc_task ON mobile_commands(task_id);
CREATE INDEX IF NOT EXISTS idx_mc_status ON mobile_commands(status);
`

// EnsureMobileCommandsTable creates the mobile command queue table if absent.
func (d *DB) EnsureMobileCommandsTable() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(mobileCommandsSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// MobileCommand is one queued device command.
type MobileCommand struct {
	ID         int64          `json:"id"`
	DeviceID   string         `json:"device_id"`
	TaskID     int64          `json:"task_id"`
	Cmd        map[string]any `json:"cmd"`
	Status     string         `json:"status"`
	Result     map[string]any `json:"result,omitempty"`
	Error      string         `json:"error,omitempty"`
}

// InsertMobileCommand enqueues one command; returns the assigned id.
func (d *DB) InsertMobileCommand(deviceID string, taskID int64, cmd map[string]any) (int64, error) {
	b, err := json.Marshal(cmd)
	if err != nil {
		return 0, err
	}
	var id int64
	err = d.QueryRow(`
INSERT INTO mobile_commands(device_id, task_id, cmd) VALUES (NULLIF($1,''), NULLIF($2,0), $3)
RETURNING id`, deviceID, taskID, string(b)).Scan(&id)
	return id, err
}

// ClaimMobileCommands atomically claims up to `limit` pending commands for one
// device (transitions pending → executing with claimed_at timestamp). Uses a
// single UPDATE ... RETURNING to guarantee no double-delivery across polls.
func (d *DB) ClaimMobileCommands(deviceID string, limit int) ([]MobileCommand, error) {
	if limit <= 0 || limit > 32 {
		limit = 8
	}
	rows, err := d.Query(`
UPDATE mobile_commands SET status='executing', claimed_at=now()
WHERE id IN (
    SELECT id FROM mobile_commands
    WHERE (device_id=$1 OR device_id IS NULL OR device_id='') AND status='pending'
    ORDER BY id ASC LIMIT $2
) RETURNING id, COALESCE(device_id,''), task_id, cmd`, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MobileCommand
	for rows.Next() {
		var mc MobileCommand
		var raw []byte
		var taskID any
		if err := rows.Scan(&mc.ID, &mc.DeviceID, &taskID, &raw); err != nil {
			return out, err
		}
		if v, ok := taskID.(int64); ok {
			mc.TaskID = v
		}
		if err := json.Unmarshal(raw, &mc.Cmd); err != nil {
			mc.Cmd = map[string]any{"raw": string(raw)}
		}
		mc.Status = "executing"
		out = append(out, mc)
	}
	return out, rows.Err()
}

// FinishMobileCommand stores the device-side result (done or failed).
func (d *DB) FinishMobileCommand(id int64, ok bool, result map[string]any, errMsg string) error {
	status := "done"
	if !ok {
		status = "failed"
	}
	var raw any
	if result != nil {
		b, err := json.Marshal(result)
		if err != nil {
			return err
		}
		raw = string(b)
	}
	_, err := d.Exec(`
UPDATE mobile_commands SET status=$2, result=$3, error=NULLIF($4,''), finished_at=now()
WHERE id=$1`, id, status, raw, errMsg)
	return err
}

// GetMobileCommand fetches one command+result by id (for the agent to poll).
func (d *DB) GetMobileCommand(id int64) (*MobileCommand, error) {
	row := d.QueryRow(`SELECT id, COALESCE(device_id,''), COALESCE(task_id,0), cmd, status, COALESCE(result,'{}'::jsonb), COALESCE(error,'') FROM mobile_commands WHERE id=$1`, id)
	var mc MobileCommand
	var raw, resRaw []byte
	if err := row.Scan(&mc.ID, &mc.DeviceID, &mc.TaskID, &raw, &mc.Status, &resRaw, &mc.Error); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(raw, &mc.Cmd)
	_ = json.Unmarshal(resRaw, &mc.Result)
	return &mc, nil
}

// RequeueStaleMobileCommands re-queues executing commands older than `secs`
// (device died mid-execution). Returns the number of rows recycled.
func (d *DB) RequeueStaleMobileCommands(secs int) (int64, error) {
	res, err := d.Exec(`
UPDATE mobile_commands SET status='pending', claimed_at=NULL
WHERE status='executing' AND claimed_at < now() - make_interval(secs => $1)`, secs)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
