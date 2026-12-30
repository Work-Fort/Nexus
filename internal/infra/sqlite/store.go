// SPDX-License-Identifier: Apache-2.0
package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"github.com/Work-Fort/Nexus/internal/domain"
)

//go:embed migrations/*.sql
var embedMigrations embed.FS

const timeFormat = "2006-01-02T15:04:05.000Z"

// Store implements domain.VMStore and VirtualNetworkStore backed by SQLite.
type Store struct {
	db *sql.DB
	q  *Queries
}

var _ domain.VirtualNetworkStore = (*Store)(nil)

// Open creates a new SQLite-backed store at the given path.
// Use ":memory:" for an in-memory database (tests).
func Open(path string) (*Store, error) {
	sqldb, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	if _, err := sqldb.Exec("PRAGMA foreign_keys = ON"); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("enable foreign keys: %w", err)
	}
	if _, err := sqldb.Exec("PRAGMA journal_mode = WAL"); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("set journal mode: %w", err)
	}
	if _, err := sqldb.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("set busy timeout: %w", err)
	}
	if _, err := sqldb.Exec("PRAGMA synchronous = NORMAL"); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("set synchronous: %w", err)
	}
	if _, err := sqldb.Exec("PRAGMA wal_autocheckpoint = 1000"); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("set wal_autocheckpoint: %w", err)
	}
	sqldb.SetMaxOpenConns(1)

	if err := runMigrations(sqldb); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	s := &Store{db: sqldb, q: New(sqldb)}
	if err := s.seedTemplates(context.Background()); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("seed templates: %w", err)
	}
	return s, nil
}

// Close closes the database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

func runMigrations(db *sql.DB) error {
	fsys, err := fs.Sub(embedMigrations, "migrations")
	if err != nil {
		return fmt.Errorf("migrations fs: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, db, fsys)
	if err != nil {
		return fmt.Errorf("goose provider: %w", err)
	}
	if _, err := provider.Up(context.Background()); err != nil {
		return fmt.Errorf("goose up: %w", err)
	}
	return nil
}

// --- domain.VMStore implementation ---

func (s *Store) Create(ctx context.Context, vm *domain.VM) error {
	var dnsServers, dnsSearch sql.NullString
	if vm.DNSConfig != nil {
		if len(vm.DNSConfig.Servers) > 0 {
			b, _ := json.Marshal(vm.DNSConfig.Servers)
			dnsServers = sql.NullString{String: string(b), Valid: true}
		}
		if len(vm.DNSConfig.Search) > 0 {
			b, _ := json.Marshal(vm.DNSConfig.Search)
			dnsSearch = sql.NullString{String: string(b), Valid: true}
		}
	}
	var initVal int64
	if vm.Init {
		initVal = 1
	}
	var templateID sql.NullString
	if vm.TemplateID != "" {
		templateID = sql.NullString{String: vm.TemplateID, Valid: true}
	}
	var scriptOverride sql.NullString
	if vm.ScriptOverride != "" {
		scriptOverride = sql.NullString{String: vm.ScriptOverride, Valid: true}
	}
	envJSON := "{}"
	if len(vm.Env) > 0 {
		b, _ := json.Marshal(vm.Env)
		envJSON = string(b)
	}
	if err := s.q.InsertVM(ctx, InsertVMParams{
		ID:              vm.ID,
		NodeID:          vm.NodeID,
		Name:            vm.Name,
		Image:           vm.Image,
		Runtime:         vm.Runtime,
		State:           string(vm.State),
		CreatedAt:       vm.CreatedAt.UTC().Format(timeFormat),
		Ip:              vm.IP,
		Gateway:         vm.Gateway,
		NetnsPath:       vm.NetNSPath,
		NetworkID:       vm.NetworkID,
		DnsServers:      dnsServers,
		DnsSearch:       dnsSearch,
		RootSize:        vm.RootSize,
		RestartPolicy:   string(vm.RestartPolicy),
		RestartStrategy: string(vm.RestartStrategy),
		Shell:           vm.Shell,
		Init:            initVal,
		TemplateID:      templateID,
		ScriptOverride:  scriptOverride,
		Env:             envJSON,
	}); err != nil {
		return mapUnique(err, "VM "+vm.Name)
	}
	if vm.Owner != "" || vm.Cores != 0 || vm.MemoryMiB != 0 || vm.IdleTimeoutSec != 0 || vm.MaxDurationSec != 0 || vm.StoppedTTLSec != 0 || vm.StopGraceSec != 0 || vm.RestartMaxTries != 0 || vm.RunsAs != "" || vm.HealthCheck != nil || vm.NestedContainers || len(vm.Shares) > 0 {
		sharesJSON := ""
		if len(vm.Shares) > 0 {
			b, _ := json.Marshal(vm.Shares)
			sharesJSON = string(b)
		}
		healthCheck, err := marshalHealthCheck(vm.HealthCheck)
		if err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx,
			`UPDATE vms SET owner = ?, cores = ?, memory_mib = ?, memory_gib = ?, idle_timeout_sec = ?, max_duration_sec = ?, stopped_ttl_sec = ?, stop_grace_sec = ?, restart_max_tries = ?, runs_as = ?, health_check = ?, nested_containers = ?, shares = ? WHERE id = ?`,
			vm.Owner, vm.Cores, vm.MemoryMiB, domain.MiBToGiBCeil(vm.MemoryMiB), vm.IdleTimeoutSec, vm.MaxDurationSec, vm.StoppedTTLSec, vm.StopGraceSec, vm.RestartMaxTries, vm.RunsAs, healthCheck, vm.NestedContainers, sharesJSON, vm.ID); err != nil {
			return fmt.Errorf("update vm resource metadata: %w", err)
		}
	}
	if vm.Creator != "" {
		if _, err := s.db.ExecContext(ctx, `UPDATE vms SET creator = ? WHERE id = ?`, vm.Creator, vm.ID); err != nil {
			return fmt.Errorf("update vm creator: %w", err)
		}
	}
	if len(vm.Labels) > 0 {
		b, _ := json.Marshal(vm.Labels)
		if _, err := s.db.ExecContext(ctx, `UPDATE vms SET labels = ? WHERE id = ?`, string(b), vm.ID); err != nil {
			return fmt.Errorf("update vm labels: %w", err)
		}
	}
	if vm.User != "" || len(vm.AdditionalGIDs) > 0 || vm.AllowRoot || vm.AllowRootReason != "" {
		gidsJSON := ""
		if len(vm.AdditionalGIDs) > 0 {
			b, _ := json.Marshal(vm.AdditionalGIDs)
			gidsJSON = string(b)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE vms SET container_user = ?, additional_gids = ?, allow_root = ?, allow_root_reason = ? WHERE id = ?`,
			vm.User, gidsJSON, vm.AllowRoot, vm.AllowRootReason, vm.ID); err != nil {
			return fmt.Errorf("update vm user: %w", err)
		}
	}
	if vm.ProjectID != "" || len(vm.Endpoints) > 0 {
		if _, err := s.db.ExecContext(ctx, `UPDATE vms SET project_id = ?, endpoints = ? WHERE id = ?`, vm.ProjectID, marshalEndpoints(vm.Endpoints), vm.ID); err != nil {
			return fmt.Errorf("update vm project and endpoints: %w", err)
		}
	}
	if len(vm.DeviceClasses) > 0 {
		if err := s.SetVMDeviceClasses(ctx, vm.ID, vm.DeviceClasses); err != nil {
			return fmt.Errorf("update vm device classes: %w", err)
		}
	}
	if vm.SecretsExpected {
		if err := s.SetSecretsExpected(ctx, vm.ID, true); err != nil {
			return fmt.Errorf("update vm secrets expected: %w", err)
		}
	}
	for _, tag := range vm.Tags {
		if err := s.q.InsertTag(ctx, InsertTagParams{VmID: vm.ID, Tag: tag}); err != nil {
			return fmt.Errorf("insert tag %q: %w", tag, err)
		}
	}
	return nil
}

func (s *Store) Get(ctx context.Context, id string) (*domain.VM, error) {
	row, err := s.q.GetVM(ctx, id)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("get vm: %w", err)
	}
	vm, err := vmFromRow(row)
	if err != nil {
		return nil, err
	}
	vm.Tags, err = s.loadTags(ctx, vm.ID)
	if err != nil {
		return nil, fmt.Errorf("load tags: %w", err)
	}
	s.loadVMResourceFields(ctx, vm)
	return vm, nil
}

func (s *Store) GetByName(ctx context.Context, name string) (*domain.VM, error) {
	row, err := s.q.GetVMByName(ctx, name)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("get vm by name: %w", err)
	}
	vm, err := vmFromRow(row)
	if err != nil {
		return nil, err
	}
	vm.Tags, err = s.loadTags(ctx, vm.ID)
	if err != nil {
		return nil, fmt.Errorf("load tags: %w", err)
	}
	s.loadVMResourceFields(ctx, vm)
	return vm, nil
}

func (s *Store) List(ctx context.Context, filter domain.VMFilter) ([]*domain.VM, error) {
	if len(filter.Tags) > 0 {
		return s.listByTags(ctx, filter.Tags, filter.TagMatch, filter.NodeID)
	}
	var rows []Vm
	var err error
	if filter.NodeID != "" {
		rows, err = s.listByNode(ctx, filter.NodeID)
	} else {
		rows, err = s.q.ListVMs(ctx)
	}
	if err != nil {
		return nil, fmt.Errorf("list vms: %w", err)
	}
	vms := make([]*domain.VM, len(rows))
	for i, r := range rows {
		vm, err := vmFromRow(r)
		if err != nil {
			return nil, err
		}
		vm.Tags, err = s.loadTags(ctx, vm.ID)
		if err != nil {
			return nil, fmt.Errorf("load tags: %w", err)
		}
		s.loadVMResourceFields(ctx, vm)
		vms[i] = vm
	}
	return vms, nil
}

func (s *Store) listByNode(ctx context.Context, nodeID string) ([]Vm, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, node_id, name, image, runtime, state, created_at, started_at, stopped_at, ip, gateway, netns_path, network_id, dns_servers, dns_search, root_size, restart_policy, restart_strategy, shell, init, template_id, script_override, env
		 FROM vms WHERE node_id = ? ORDER BY created_at DESC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Vm
	for rows.Next() {
		var row Vm
		if err := rows.Scan(&row.ID, &row.NodeID, &row.Name, &row.Image, &row.Runtime,
			&row.State, &row.CreatedAt, &row.StartedAt, &row.StoppedAt,
			&row.Ip, &row.Gateway, &row.NetnsPath, &row.NetworkID, &row.DnsServers,
			&row.DnsSearch, &row.RootSize, &row.RestartPolicy, &row.RestartStrategy, &row.Shell,
			&row.Init, &row.TemplateID, &row.ScriptOverride, &row.Env); err != nil {
			return nil, err
		}
		items = append(items, row)
	}
	return items, rows.Err()
}

func (s *Store) listByTags(ctx context.Context, tags []string, matchMode, nodeID string) ([]*domain.VM, error) {
	placeholders := make([]string, len(tags))
	args := make([]any, len(tags))
	for i, t := range tags {
		placeholders[i] = "?"
		args[i] = t
	}
	inClause := strings.Join(placeholders, ",")
	nodeClause := ""
	if nodeID != "" {
		nodeClause = " AND v.node_id = ?"
		args = append(args, nodeID)
	}

	var query string
	if matchMode == "any" {
		query = `SELECT DISTINCT v.id, v.node_id, v.name, v.image, v.runtime, v.state,
			v.created_at, v.started_at, v.stopped_at, v.ip, v.gateway, v.netns_path, v.network_id,
			v.dns_servers, v.dns_search, v.root_size, v.restart_policy, v.restart_strategy, v.shell,
			v.init, v.template_id, v.script_override, v.env
			FROM vms v JOIN vm_tags t ON v.id = t.vm_id
			WHERE t.tag IN (` + inClause + `)` + nodeClause + ` ORDER BY v.created_at DESC`
	} else {
		query = `SELECT v.id, v.node_id, v.name, v.image, v.runtime, v.state,
			v.created_at, v.started_at, v.stopped_at, v.ip, v.gateway, v.netns_path, v.network_id,
			v.dns_servers, v.dns_search, v.root_size, v.restart_policy, v.restart_strategy, v.shell,
			v.init, v.template_id, v.script_override, v.env
			FROM vms v JOIN vm_tags t ON v.id = t.vm_id
			WHERE t.tag IN (` + inClause + `)` + nodeClause + `
			GROUP BY v.id HAVING COUNT(DISTINCT t.tag) = ?
			ORDER BY v.created_at DESC`
		args = append(args, len(tags))
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list vms by tags: %w", err)
	}
	defer rows.Close()

	// Collect all rows first so we close the cursor before calling loadTags
	// (SQLite allows only one active statement per connection).
	var scanned []Vm
	for rows.Next() {
		var row Vm
		if err := rows.Scan(&row.ID, &row.NodeID, &row.Name, &row.Image, &row.Runtime,
			&row.State, &row.CreatedAt, &row.StartedAt, &row.StoppedAt,
			&row.Ip, &row.Gateway, &row.NetnsPath, &row.NetworkID, &row.DnsServers,
			&row.DnsSearch, &row.RootSize, &row.RestartPolicy, &row.RestartStrategy, &row.Shell,
			&row.Init, &row.TemplateID, &row.ScriptOverride, &row.Env); err != nil {
			return nil, fmt.Errorf("scan vm: %w", err)
		}
		scanned = append(scanned, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	vms := make([]*domain.VM, 0, len(scanned))
	for _, row := range scanned {
		vm, err := vmFromRow(row)
		if err != nil {
			return nil, err
		}
		vm.Tags, err = s.loadTags(ctx, vm.ID)
		if err != nil {
			return nil, fmt.Errorf("load tags: %w", err)
		}
		s.loadVMResourceFields(ctx, vm)
		vms = append(vms, vm)
	}
	return vms, nil
}

func (s *Store) UpdateState(ctx context.Context, id string, state domain.VMState, now time.Time) error {
	if err := s.updateState(ctx, id, state, now); err != nil {
		return err
	}
	// A new state means a new task or none: neither is paused.
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET paused = 0 WHERE id = ?`, id)
	return err
}

func (s *Store) updateState(ctx context.Context, id string, state domain.VMState, now time.Time) error {
	ts := now.UTC().Format(timeFormat)
	switch state {
	case domain.VMStateRunning:
		return s.q.UpdateVMStarted(ctx, UpdateVMStartedParams{
			StartedAt: sql.NullString{String: ts, Valid: true},
			ID:        id,
		})
	case domain.VMStateStopped:
		return s.q.UpdateVMStopped(ctx, UpdateVMStoppedParams{
			StoppedAt: sql.NullString{String: ts, Valid: true},
			ID:        id,
		})
	case domain.VMStateCreated:
		return s.q.UpdateVMStateCreated(ctx, id)
	default:
		return fmt.Errorf("unknown state: %s", state)
	}
}

func (s *Store) UpdateRootSize(ctx context.Context, id string, rootSize int64) error {
	return s.q.UpdateVMRootSize(ctx, UpdateVMRootSizeParams{RootSize: rootSize, ID: id})
}

func (s *Store) UpdateRestartPolicy(ctx context.Context, id string, policy domain.RestartPolicy, strategy domain.RestartStrategy) error {
	return s.q.UpdateVMRestartPolicy(ctx, UpdateVMRestartPolicyParams{
		RestartPolicy:   string(policy),
		RestartStrategy: string(strategy),
		ID:              id,
	})
}

func (s *Store) UpdateShell(ctx context.Context, id, shell string) error {
	return s.q.UpdateVMShell(ctx, UpdateVMShellParams{
		Shell: shell,
		ID:    id,
	})
}

func (s *Store) UpdateEnv(ctx context.Context, id string, env map[string]string) error {
	envJSON := "{}"
	if len(env) > 0 {
		b, _ := json.Marshal(env)
		envJSON = string(b)
	}
	return s.q.UpdateVMEnv(ctx, UpdateVMEnvParams{Env: envJSON, ID: id})
}

func (s *Store) UpdateShares(ctx context.Context, id string, shares []string) error {
	sharesJSON := ""
	if len(shares) > 0 {
		b, _ := json.Marshal(shares)
		sharesJSON = string(b)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET shares = ? WHERE id = ?`, sharesJSON, id)
	return err
}

func (s *Store) UpdateImage(ctx context.Context, id, image, templateID string) error {
	return s.q.UpdateVMImage(ctx, UpdateVMImageParams{
		Image:      image,
		TemplateID: sql.NullString{String: templateID, Valid: templateID != ""},
		ID:         id,
	})
}

func (s *Store) UpdateImageAndRoot(ctx context.Context, id, image, templateID string, allowRoot bool, allowRootReason string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET image = ?, template_id = ?, allow_root = ?, allow_root_reason = ? WHERE id = ?`,
		image, sql.NullString{String: templateID, Valid: templateID != ""}, allowRoot, allowRootReason, id)
	return err
}

func (s *Store) UpdateResources(ctx context.Context, id string, cores, memoryMiB int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET cores = ?, memory_mib = ?, memory_gib = ? WHERE id = ?`, cores, memoryMiB, domain.MiBToGiBCeil(memoryMiB), id)
	return err
}

// SetOwnerIf implements domain.VMStore.
func (s *Store) SetOwnerIf(ctx context.Context, id, expected, owner string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE vms SET owner = ? WHERE id = ? AND owner = ? AND state <> ?`, owner, id, expected, string(domain.VMStateRunning))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) UpdateStopGrace(ctx context.Context, id string, graceSec int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET stop_grace_sec = ? WHERE id = ?`, graceSec, id)
	return err
}

func (s *Store) UpdateRunsAs(ctx context.Context, id, runsAs string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET runs_as = ? WHERE id = ?`, runsAs, id)
	return err
}

func (s *Store) SetSecretsExpected(ctx context.Context, id string, expected bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET secrets_expected = ? WHERE id = ?`, expected, id)
	return err
}

func (s *Store) UpdateRestartMaxTries(ctx context.Context, id string, maxTries int) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE vms SET restart_max_tries = ?, restart_tries = 0, restart_gave_up = FALSE WHERE id = ?`, maxTries, id)
	return err
}

func (s *Store) SetRestartTries(ctx context.Context, id string, tries int, gaveUp bool) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE vms SET restart_tries = ?, restart_gave_up = ? WHERE id = ?`, tries, gaveUp, id)
	return err
}

func (s *Store) UpdateHealthCheck(ctx context.Context, id string, check *domain.HealthCheck) error {
	checkJSON, err := marshalHealthCheck(check)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE vms SET health_check = ? WHERE id = ?`, checkJSON, id)
	return err
}

func (s *Store) SetHealthStatus(ctx context.Context, id string, status domain.HealthStatus) error {
	b, err := json.Marshal(status)
	if err != nil {
		return fmt.Errorf("marshal health status: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `UPDATE vms SET health_status = ? WHERE id = ?`, string(b), id)
	return err
}

func marshalHealthCheck(check *domain.HealthCheck) (string, error) {
	if check == nil {
		return "", nil
	}
	b, err := json.Marshal(check)
	if err != nil {
		return "", fmt.Errorf("marshal health check: %w", err)
	}
	return string(b), nil
}

func (s *Store) SetDrain(ctx context.Context, id string, deadline *time.Time, hold bool) error {
	var d sql.NullString
	if deadline != nil {
		d = sql.NullString{String: deadline.UTC().Format(timeFormat), Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET drain_deadline = ?, stop_hold = ? WHERE id = ?`, d, hold, id)
	return err
}

func (s *Store) SetHold(ctx context.Context, id string, h domain.VMHold) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET held = ?, hold_generation = ?, hold_id = ?, hold_reason = ?, held_by = ? WHERE id = ?`,
		h.Held, h.Generation, h.ID, h.Reason, h.By, id)
	return err
}

func (s *Store) SetPaused(ctx context.Context, id string, paused bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET paused = ? WHERE id = ?`, paused, id)
	return err
}

func (s *Store) RecordExit(ctx context.Context, id string, exitCode *int, reason, detail string, stoppedAt time.Time) error {
	var code sql.NullInt64
	if exitCode != nil {
		code = sql.NullInt64{Int64: int64(*exitCode), Valid: true}
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE vms SET state = 'stopped', stopped_at = ?, last_exit_code = ?, exit_reason = ?, exit_detail = ?, drain_deadline = NULL, paused = 0 WHERE id = ?`,
		stoppedAt.UTC().Format(timeFormat), code, reason, domain.CleanExitDetail(detail), id)
	return err
}

func (s *Store) ClearExit(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET last_exit_code = NULL, exit_reason = '', exit_detail = '' WHERE id = ?`, id)
	return err
}

func (s *Store) UpdateNetwork(ctx context.Context, id, ip, gateway, netnsPath string) error {
	return s.q.UpdateVMNetwork(ctx, UpdateVMNetworkParams{
		Ip:        ip,
		Gateway:   gateway,
		NetnsPath: netnsPath,
		ID:        id,
	})
}

func (s *Store) SetTags(ctx context.Context, vmID string, tags []string) error {
	if err := s.q.DeleteTagsByVM(ctx, vmID); err != nil {
		return fmt.Errorf("delete tags: %w", err)
	}
	for _, tag := range tags {
		if err := s.q.InsertTag(ctx, InsertTagParams{VmID: vmID, Tag: tag}); err != nil {
			return fmt.Errorf("insert tag %q: %w", tag, err)
		}
	}
	return nil
}

func (s *Store) loadTags(ctx context.Context, vmID string) ([]string, error) {
	return s.q.GetTagsByVM(ctx, vmID)
}

func (s *Store) Delete(ctx context.Context, id string) error {
	return s.q.DeleteVM(ctx, id)
}

// --- domain.DriveStore implementation ---

func (s *Store) CreateDrive(ctx context.Context, d *domain.Drive) error {
	// The drive and its attachments (import, snapshot clone) go in one
	// transaction, so a failed attachment leaves no half-made drive.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin create drive: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	if err := s.q.WithTx(tx).InsertDrive(ctx, InsertDriveParams{
		ID:        d.ID,
		NodeID:    d.NodeID,
		Name:      d.Name,
		SizeBytes: int64(d.SizeBytes),
		MountPath: d.MountPath,
		CreatedAt: d.CreatedAt.UTC().Format(timeFormat),
	}); err != nil {
		return mapUnique(err, "drive "+d.Name)
	}
	if d.Owner != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE drives SET owner = ? WHERE id = ?`, d.Owner, d.ID); err != nil {
			return fmt.Errorf("update drive owner: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE drives SET tags = ? WHERE id = ?`, marshalDriveTags(d.Tags), d.ID); err != nil {
		return fmt.Errorf("set drive tags: %w", err)
	}
	var tierAt sql.NullString
	if d.TierUpdatedAt != nil {
		tierAt = sql.NullString{String: d.TierUpdatedAt.UTC().Format(timeFormat), Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE drives SET tier = ?, pin_hot = ?, tier_updated_at = ? WHERE id = ?`,
		string(d.EffectiveTier()), boolToInt64(d.PinHot), tierAt, d.ID); err != nil {
		return fmt.Errorf("set drive tier: %w", err)
	}
	for _, a := range d.Attachments {
		if err := insertDriveAttachment(ctx, tx, d.ID, a.VMID, a.ReadOnly); err != nil {
			return fmt.Errorf("attach drive to VM %s: %w", a.VMID, err)
		}
	}
	return tx.Commit()
}

// mapUnique turns a unique or primary-key violation from an insert into
// domain.ErrAlreadyExists, as the PostgreSQL store does. Other errors (and
// nil) pass through.
func mapUnique(err error, what string) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return fmt.Errorf("%s: %w", what, domain.ErrAlreadyExists)
	}
	return err
}

// insertDriveAttachment adds one attachment row. A second writable
// attachment (idx_drive_attachments_one_writer) maps to
// domain.ErrDriveAttached; attaching the same VM twice (primary key) maps
// to domain.ErrValidation.
func insertDriveAttachment(ctx context.Context, db DBTX, driveID, vmID string, readOnly bool) error {
	_, err := db.ExecContext(ctx,
		`INSERT INTO drive_attachments (drive_id, vm_id, read_only) VALUES (?, ?, ?)`,
		driveID, vmID, boolToInt64(readOnly))
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "UNIQUE constraint failed") {
		if strings.Contains(msg, "drive_attachments.vm_id") {
			return fmt.Errorf("drive is already attached to VM %s: %w", vmID, domain.ErrValidation)
		}
		if strings.Contains(msg, "drive_attachments.drive_id") {
			return fmt.Errorf("drive already has a writable attachment: %w", domain.ErrDriveAttached)
		}
	}
	return err
}

func (s *Store) GetDrive(ctx context.Context, id string) (*domain.Drive, error) {
	row, err := s.q.GetDrive(ctx, id)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("get drive: %w", err)
	}
	d, err := driveFromRow(row)
	if err != nil {
		return nil, err
	}
	if err := s.loadDriveExtras(ctx, d); err != nil {
		return nil, err
	}
	return d, nil
}

func (s *Store) GetDriveByName(ctx context.Context, name string) (*domain.Drive, error) {
	row, err := s.q.GetDriveByName(ctx, name)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("get drive by name: %w", err)
	}
	d, err := driveFromRow(row)
	if err != nil {
		return nil, err
	}
	if err := s.loadDriveExtras(ctx, d); err != nil {
		return nil, err
	}
	return d, nil
}

func (s *Store) ListDrives(ctx context.Context) ([]*domain.Drive, error) {
	rows, err := s.q.ListDrives(ctx)
	if err != nil {
		return nil, fmt.Errorf("list drives: %w", err)
	}
	return s.drivesFromRows(ctx, rows)
}

func (s *Store) drivesFromRows(ctx context.Context, rows []Drive) ([]*domain.Drive, error) {
	drives := make([]*domain.Drive, len(rows))
	for i, r := range rows {
		d, err := driveFromRow(r)
		if err != nil {
			return nil, err
		}
		if err := s.loadDriveExtras(ctx, d); err != nil {
			return nil, err
		}
		drives[i] = d
	}
	return drives, nil
}

func (s *Store) AttachDrive(ctx context.Context, driveID, vmID string, readOnly bool) error {
	return insertDriveAttachment(ctx, s.db, driveID, vmID, readOnly)
}

func (s *Store) DetachDrive(ctx context.Context, driveID, vmID string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM drive_attachments WHERE drive_id = ? AND vm_id = ?`, driveID, vmID)
	return err
}

func (s *Store) DetachAllDrives(ctx context.Context, vmID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM drive_attachments WHERE vm_id = ?`, vmID)
	return err
}

func (s *Store) GetDrivesByVM(ctx context.Context, vmID string) ([]*domain.Drive, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id, d.node_id, d.name, d.size_bytes, d.mount_path, d.vm_id, d.created_at, d.read_only
		FROM drives d JOIN drive_attachments a ON a.drive_id = d.id
		WHERE a.vm_id = ? ORDER BY d.name`, vmID)
	if err != nil {
		return nil, fmt.Errorf("get drives by vm: %w", err)
	}
	var list []Drive
	for rows.Next() {
		var r Drive
		if err := rows.Scan(&r.ID, &r.NodeID, &r.Name, &r.SizeBytes, &r.MountPath, &r.VmID, &r.CreatedAt, &r.ReadOnly); err != nil {
			rows.Close()
			return nil, fmt.Errorf("get drives by vm: %w", err)
		}
		list = append(list, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("get drives by vm: %w", err)
	}
	rows.Close()
	return s.drivesFromRows(ctx, list)
}

func (s *Store) DeleteDrive(ctx context.Context, id string) error {
	return s.q.DeleteDrive(ctx, id)
}

// UpdateDriveTier records the drive's storage tier and when it changed, and
// returns only once the change is durable: the store otherwise runs WAL with
// synchronous=NORMAL, where a commit may be lost on a power cut until the
// next checkpoint, and tiering deletes data on the strength of this record.
// The update runs with synchronous=FULL, which syncs the WAL at commit.
func (s *Store) UpdateDriveTier(ctx context.Context, id string, tier domain.DriveTier, updatedAt time.Time) error {
	if tier == "" {
		tier = domain.DriveTierHot
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("update drive %s: %w", id, err)
	}
	defer conn.Close() //nolint:errcheck // returns the connection to the pool
	if _, err := conn.ExecContext(ctx, "PRAGMA synchronous = FULL"); err != nil {
		return fmt.Errorf("update drive %s: durable write: %w", id, err)
	}
	defer func() {
		// Back to the store's normal setting for everything else.
		if _, err := conn.ExecContext(context.WithoutCancel(ctx), "PRAGMA synchronous = NORMAL"); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn }) // drop the connection rather than leak FULL
		}
	}()
	return updateDriveOn(ctx, conn, id, `UPDATE drives SET tier = ?, tier_updated_at = ? WHERE id = ?`,
		string(tier), updatedAt.UTC().Format(timeFormat), id)
}

// UpdateDriveSize records the drive's new size in bytes.
func (s *Store) UpdateDriveSize(ctx context.Context, id string, sizeBytes uint64) error {
	return s.updateDrive(ctx, id, `UPDATE drives SET size_bytes = ? WHERE id = ?`, int64(sizeBytes), id)
}

// UpdateDrivePinHot sets whether idle tiering must leave the drive hot.
func (s *Store) UpdateDrivePinHot(ctx context.Context, id string, pinHot bool) error {
	return s.updateDrive(ctx, id, `UPDATE drives SET pin_hot = ? WHERE id = ?`, boolToInt64(pinHot), id)
}

// UpdateDriveCredentialCustody sets the drive's credential protection and
// bound VM.
func (s *Store) UpdateDriveCredentialCustody(ctx context.Context, id string, protected bool, vmID string) error {
	return s.updateDrive(ctx, id, `UPDATE drives SET credential_protected = ?, credential_vm_id = ? WHERE id = ?`,
		boolToInt64(protected), vmID, id)
}

// UpdateDriveOwner replaces the drive's owner and tags.
func (s *Store) UpdateDriveOwner(ctx context.Context, id, owner string, tags []string) error {
	return s.updateDrive(ctx, id, `UPDATE drives SET owner = ?, tags = ? WHERE id = ?`, owner, marshalDriveTags(tags), id)
}

// marshalDriveTags encodes tags for the drives.tags column; nil is `[]`.
func marshalDriveTags(tags []string) string {
	if len(tags) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(tags) // a []string always marshals
	return string(b)
}

// updateDrive runs an update of one drive row, returning domain.ErrNotFound
// if there is no such drive.
func (s *Store) updateDrive(ctx context.Context, id, query string, args ...any) error {
	return updateDriveOn(ctx, s.db, id, query, args...)
}

func updateDriveOn(ctx context.Context, db DBTX, id, query string, args ...any) error {
	res, err := db.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("update drive %s: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update drive %s: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("drive %s: %w", id, domain.ErrNotFound)
	}
	return nil
}

// --- domain.DeviceStore implementation ---

const deviceSelect = `SELECT id, name, host_path, container_path, permissions, gid, created_at, class, shared, physical_key FROM devices`

func (s *Store) CreateDevice(ctx context.Context, d *domain.Device) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO devices (id, name, host_path, container_path, permissions, gid, vm_id, created_at, class, shared, physical_key) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)`,
		d.ID, d.Name, d.HostPath, d.ContainerPath, d.Permissions, int64(d.GID), d.CreatedAt.UTC().Format(timeFormat),
		string(d.Class), boolToInt64(d.Shared), d.PhysicalKey)
	if err != nil {
		return err
	}
	if d.VMID != "" {
		if err := s.AttachDevice(ctx, d.ID, d.VMID); err != nil {
			s.db.ExecContext(context.WithoutCancel(ctx), `DELETE FROM devices WHERE id = ?`, d.ID) //nolint:errcheck // best-effort rollback
			return err
		}
	}
	return nil
}

func (s *Store) GetDevice(ctx context.Context, id string) (*domain.Device, error) {
	return s.queryDevice(ctx, deviceSelect+` WHERE id = ?`, id)
}

func (s *Store) ListDevices(ctx context.Context) ([]*domain.Device, error) {
	return s.queryDevices(ctx, deviceSelect+` ORDER BY created_at DESC`)
}

// AttachDevice attaches in one transaction, refusing when the physical device
// is held exclusively by another VM, or the device is exclusive and the
// physical device is held by another VM through any mapping.
func (s *Store) AttachDevice(ctx context.Context, deviceID, vmID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	var key string
	var shared int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(NULLIF(physical_key, ''), host_path), shared FROM devices WHERE id = ?`, deviceID).
		Scan(&key, &shared); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err
	}
	var holder string
	err = tx.QueryRowContext(ctx, `
		SELECT a.vm_id FROM device_attachments a JOIN devices o ON o.id = a.device_id
		WHERE COALESCE(NULLIF(o.physical_key, ''), o.host_path) = ? AND a.vm_id <> ? AND (o.shared = 0 OR ? = 0)
		LIMIT 1`, key, vmID, shared).Scan(&holder)
	switch {
	case err == nil:
		return fmt.Errorf("physical device %s held by VM %s: %w", key, holder, domain.ErrDeviceAttached)
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO device_attachments (device_id, vm_id) VALUES (?, ?)`, deviceID, vmID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DetachDevice(ctx context.Context, deviceID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM device_attachments WHERE device_id = ?`, deviceID)
	return err
}

func (s *Store) DetachDeviceFromVM(ctx context.Context, deviceID, vmID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM device_attachments WHERE device_id = ? AND vm_id = ?`, deviceID, vmID)
	return err
}

func (s *Store) DetachAllDevices(ctx context.Context, vmID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM device_attachments WHERE vm_id = ?`, vmID)
	return err
}

func (s *Store) GetDevicesByVM(ctx context.Context, vmID string) ([]*domain.Device, error) {
	return s.queryDevices(ctx, deviceSelect+` WHERE id IN (SELECT device_id FROM device_attachments WHERE vm_id = ?) ORDER BY host_path`, vmID)
}

func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	return s.q.DeleteDevice(ctx, id)
}

func (s *Store) GetDeviceByName(ctx context.Context, name string) (*domain.Device, error) {
	return s.queryDevice(ctx, deviceSelect+` WHERE name = ?`, name)
}

func (s *Store) SetVMDeviceClasses(ctx context.Context, vmID string, classes []domain.DeviceClass) error {
	b, err := json.Marshal(nonNilClasses(classes))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE vms SET device_classes = ? WHERE id = ?`, string(b), vmID)
	return err
}

func nonNilClasses(c []domain.DeviceClass) []domain.DeviceClass {
	if c == nil {
		return []domain.DeviceClass{}
	}
	return c
}

func (s *Store) queryDevice(ctx context.Context, q string, args ...any) (*domain.Device, error) {
	list, err := s.queryDevices(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, domain.ErrNotFound
	}
	return list[0], nil
}

func (s *Store) queryDevices(ctx context.Context, q string, args ...any) ([]*domain.Device, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query devices: %w", err)
	}
	var list []*domain.Device
	for rows.Next() {
		var d domain.Device
		var gid, shared int64
		var created, class string
		if err := rows.Scan(&d.ID, &d.Name, &d.HostPath, &d.ContainerPath, &d.Permissions, &gid, &created, &class, &shared, &d.PhysicalKey); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan device: %w", err)
		}
		d.GID, d.Class, d.Shared = uint32(gid), domain.DeviceClass(class), shared != 0
		if d.CreatedAt, err = time.Parse(timeFormat, created); err != nil {
			rows.Close()
			return nil, fmt.Errorf("parse created_at for device %s: %w", d.ID, err)
		}
		list = append(list, &d)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, d := range list {
		if err := s.loadDeviceVMs(ctx, d); err != nil {
			return nil, err
		}
	}
	return list, nil
}

func (s *Store) loadDeviceVMs(ctx context.Context, d *domain.Device) error {
	rows, err := s.db.QueryContext(ctx, `SELECT vm_id FROM device_attachments WHERE device_id = ? ORDER BY vm_id`, d.ID)
	if err != nil {
		return fmt.Errorf("device attachments: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		d.VMIDs = append(d.VMIDs, id)
	}
	if len(d.VMIDs) > 0 {
		d.VMID = d.VMIDs[0]
	}
	return rows.Err()
}

// --- Resolve methods (lookup by ID or name) ---

func (s *Store) Resolve(ctx context.Context, ref string) (*domain.VM, error) {
	row, err := s.q.ResolveVM(ctx, ResolveVMParams{ID: ref, Name: ref})
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("resolve vm: %w", err)
	}
	vm, err := vmFromRow(row)
	if err != nil {
		return nil, err
	}
	vm.Tags, err = s.loadTags(ctx, vm.ID)
	if err != nil {
		return nil, fmt.Errorf("load tags: %w", err)
	}
	s.loadVMResourceFields(ctx, vm)
	return vm, nil
}

func (s *Store) loadVMResourceFields(ctx context.Context, vm *domain.VM) {
	var sharesJSON, healthCheck, healthStatus, labelsJSON, gidsJSON, endpointsJSON string
	var exitCode sql.NullInt64
	var drainDeadline sql.NullString
	var classesJSON string
	_ = s.db.QueryRowContext(ctx, `SELECT device_classes FROM vms WHERE id = ?`, vm.ID).Scan(&classesJSON)
	vm.DeviceClasses = nil
	if classesJSON != "" && classesJSON != "[]" {
		_ = json.Unmarshal([]byte(classesJSON), &vm.DeviceClasses)
	}
	_ = s.db.QueryRowContext(ctx, `SELECT owner, cores, memory_mib, idle_timeout_sec, max_duration_sec, stopped_ttl_sec, last_exit_code, exit_reason, exit_detail, shares, stop_grace_sec, drain_deadline, stop_hold, held, paused, hold_generation, hold_id, hold_reason, held_by,
		health_check, health_status, restart_max_tries, restart_tries, restart_gave_up, nested_containers, runs_as, creator, secrets_expected, labels,
		container_user, additional_gids, allow_root, allow_root_reason, project_id, endpoints FROM vms WHERE id = ?`, vm.ID).
		Scan(&vm.Owner, &vm.Cores, &vm.MemoryMiB, &vm.IdleTimeoutSec, &vm.MaxDurationSec, &vm.StoppedTTLSec, &exitCode, &vm.ExitReason, &vm.ExitDetail, &sharesJSON, &vm.StopGraceSec, &drainDeadline, &vm.StopHold, &vm.Held, &vm.Paused, &vm.HoldGeneration, &vm.HoldID, &vm.HoldReason, &vm.HeldBy,
			&healthCheck, &healthStatus, &vm.RestartMaxTries, &vm.RestartTries, &vm.RestartGaveUp, &vm.NestedContainers, &vm.RunsAs, &vm.Creator, &vm.SecretsExpected, &labelsJSON,
			&vm.User, &gidsJSON, &vm.AllowRoot, &vm.AllowRootReason, &vm.ProjectID, &endpointsJSON)
	vm.Endpoints = unmarshalEndpoints(endpointsJSON)
	if gidsJSON != "" && gidsJSON != "[]" {
		_ = json.Unmarshal([]byte(gidsJSON), &vm.AdditionalGIDs)
	}
	if labelsJSON != "" && labelsJSON != "{}" {
		_ = json.Unmarshal([]byte(labelsJSON), &vm.Labels)
	}
	if healthCheck != "" {
		_ = json.Unmarshal([]byte(healthCheck), &vm.HealthCheck)
	}
	if healthStatus != "" {
		_ = json.Unmarshal([]byte(healthStatus), &vm.Health)
	}
	if drainDeadline.Valid {
		if t, err := time.Parse(timeFormat, drainDeadline.String); err == nil {
			vm.DrainDeadline = &t
		}
	}
	if exitCode.Valid {
		code := int(exitCode.Int64)
		vm.LastExitCode = &code
	}
	if sharesJSON != "" && sharesJSON != "[]" {
		_ = json.Unmarshal([]byte(sharesJSON), &vm.Shares)
	}
}

// loadDriveExtras fills in the drive's owner, tags, tiering state and attachments,
// which the generated drive queries don't select.
func (s *Store) loadDriveExtras(ctx context.Context, d *domain.Drive) error {
	_ = s.db.QueryRowContext(ctx, `SELECT owner FROM drives WHERE id = ?`, d.ID).
		Scan(&d.Owner)
	var tier, tagsJSON string
	var pinHot, snapSpace, credProtected int64
	var tierAt sql.NullString
	if err := s.db.QueryRowContext(ctx,
		`SELECT tier, pin_hot, tier_updated_at, tags, snapshot_space_bytes, snapshot_qgroup, credential_protected, credential_vm_id FROM drives WHERE id = ?`, d.ID).
		Scan(&tier, &pinHot, &tierAt, &tagsJSON, &snapSpace, &d.SnapshotQgroup, &credProtected, &d.CredentialVMID); err != nil {
		return fmt.Errorf("load drive tier and tags: %w", err)
	}
	d.SnapshotSpaceBytes = uint64(snapSpace)
	var tags []string
	if err := json.Unmarshal([]byte(tagsJSON), &tags); err != nil {
		return fmt.Errorf("parse tags for drive %s: %w", d.ID, err)
	}
	d.Tags = nil
	if len(tags) > 0 {
		d.Tags = tags
	}
	d.Tier = domain.DriveTier(tier)
	d.PinHot = pinHot != 0
	d.CredentialProtected = credProtected != 0
	d.TierUpdatedAt = nil
	if tierAt.Valid {
		t, err := time.Parse(timeFormat, tierAt.String)
		if err != nil {
			return fmt.Errorf("parse tier_updated_at for drive %s: %w", d.ID, err)
		}
		d.TierUpdatedAt = &t
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT vm_id, read_only FROM drive_attachments WHERE drive_id = ? ORDER BY vm_id`, d.ID)
	if err != nil {
		return fmt.Errorf("load drive attachments: %w", err)
	}
	defer rows.Close()
	d.Attachments = nil
	for rows.Next() {
		var a domain.DriveAttachment
		var ro int64
		if err := rows.Scan(&a.VMID, &ro); err != nil {
			return fmt.Errorf("scan drive attachment: %w", err)
		}
		a.ReadOnly = ro != 0
		d.Attachments = append(d.Attachments, a)
	}
	return rows.Err()
}

func (s *Store) ResolveDrive(ctx context.Context, ref string) (*domain.Drive, error) {
	row, err := s.q.ResolveDrive(ctx, ResolveDriveParams{ID: ref, Name: ref})
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("resolve drive: %w", err)
	}
	d, err := driveFromRow(row)
	if err != nil {
		return nil, err
	}
	if err := s.loadDriveExtras(ctx, d); err != nil {
		return nil, err
	}
	return d, nil
}

func (s *Store) ResolveDevice(ctx context.Context, ref string) (*domain.Device, error) {
	return s.queryDevice(ctx, deviceSelect+` WHERE id = ? OR name = ? ORDER BY id = ? DESC LIMIT 1`, ref, ref, ref)
}

// --- type conversion helpers ---

func boolToInt64(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// driveFromRow converts a sqlc-generated Drive row into a domain.Drive.
func driveFromRow(row Drive) (*domain.Drive, error) {
	d := &domain.Drive{
		ID:        row.ID,
		NodeID:    row.NodeID,
		Name:      row.Name,
		SizeBytes: uint64(row.SizeBytes),
		MountPath: row.MountPath,
	}
	var err error
	d.CreatedAt, err = time.Parse(timeFormat, row.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("parse created_at for drive %s: %w", row.ID, err)
	}
	return d, nil
}

// vmFromRow converts a sqlc-generated Vm row into a domain.VM.
func vmFromRow(row Vm) (*domain.VM, error) {
	vm := &domain.VM{
		ID:              row.ID,
		NodeID:          row.NodeID,
		Name:            row.Name,
		State:           domain.VMState(row.State),
		Image:           row.Image,
		Runtime:         row.Runtime,
		IP:              row.Ip,
		Gateway:         row.Gateway,
		NetNSPath:       row.NetnsPath,
		NetworkID:       row.NetworkID,
		RootSize:        row.RootSize,
		RestartPolicy:   domain.RestartPolicy(row.RestartPolicy),
		RestartStrategy: domain.RestartStrategy(row.RestartStrategy),
		Shell:           row.Shell,
		Init:            row.Init != 0,
		TemplateID:      row.TemplateID.String,
		ScriptOverride:  row.ScriptOverride.String,
	}
	if row.Env != "" && row.Env != "{}" {
		json.Unmarshal([]byte(row.Env), &vm.Env)
	}
	var err error
	vm.CreatedAt, err = time.Parse(timeFormat, row.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("parse created_at for %s: %w", row.ID, err)
	}
	if row.StartedAt.Valid {
		t, err := time.Parse(timeFormat, row.StartedAt.String)
		if err != nil {
			return nil, fmt.Errorf("parse started_at for %s: %w", row.ID, err)
		}
		vm.StartedAt = &t
	}
	if row.StoppedAt.Valid {
		t, err := time.Parse(timeFormat, row.StoppedAt.String)
		if err != nil {
			return nil, fmt.Errorf("parse stopped_at for %s: %w", row.ID, err)
		}
		vm.StoppedAt = &t
	}
	if row.DnsServers.Valid || row.DnsSearch.Valid {
		vm.DNSConfig = &domain.DNSConfig{}
		if row.DnsServers.Valid {
			json.Unmarshal([]byte(row.DnsServers.String), &vm.DNSConfig.Servers)
		}
		if row.DnsSearch.Valid {
			json.Unmarshal([]byte(row.DnsSearch.String), &vm.DNSConfig.Search)
		}
	}
	return vm, nil
}

// --- domain.TemplateStore implementation ---

func (s *Store) CreateTemplate(ctx context.Context, t *domain.Template) error {
	err := s.q.InsertTemplate(ctx, InsertTemplateParams{
		ID:        t.ID,
		Name:      t.Name,
		Distro:    t.Distro,
		Script:    t.Script,
		CreatedAt: t.CreatedAt.UTC().Format(timeFormat),
		UpdatedAt: t.UpdatedAt.UTC().Format(timeFormat),
	})
	return mapUnique(err, "template "+t.Name)
}

func (s *Store) GetTemplate(ctx context.Context, id string) (*domain.Template, error) {
	row, err := s.q.GetTemplate(ctx, id)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("get template: %w", err)
	}
	return templateFromRow(row)
}

func (s *Store) GetTemplateByName(ctx context.Context, name string) (*domain.Template, error) {
	row, err := s.q.GetTemplateByName(ctx, name)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("get template by name: %w", err)
	}
	return templateFromRow(row)
}

func (s *Store) GetTemplateByDistro(ctx context.Context, distro string) (*domain.Template, error) {
	row, err := s.q.GetTemplateByDistro(ctx, distro)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("get template by distro: %w", err)
	}
	return templateFromRow(row)
}

func (s *Store) ResolveTemplate(ctx context.Context, ref string) (*domain.Template, error) {
	row, err := s.q.ResolveTemplate(ctx, ResolveTemplateParams{ID: ref, Name: ref})
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("resolve template: %w", err)
	}
	return templateFromRow(row)
}

func (s *Store) ListTemplates(ctx context.Context) ([]*domain.Template, error) {
	rows, err := s.q.ListTemplates(ctx)
	if err != nil {
		return nil, fmt.Errorf("list templates: %w", err)
	}
	templates := make([]*domain.Template, len(rows))
	for i, r := range rows {
		t, err := templateFromRow(r)
		if err != nil {
			return nil, err
		}
		templates[i] = t
	}
	return templates, nil
}

func (s *Store) UpdateTemplate(ctx context.Context, id string, name, distro, script string) error {
	return s.q.UpdateTemplate(ctx, UpdateTemplateParams{
		ID:        id,
		Name:      name,
		Distro:    distro,
		Script:    script,
		UpdatedAt: time.Now().UTC().Format(timeFormat),
	})
}

func (s *Store) DeleteTemplate(ctx context.Context, id string) error {
	return s.q.DeleteTemplate(ctx, id)
}

func (s *Store) CountTemplateRefs(ctx context.Context, templateID string) (int, error) {
	n, err := s.q.CountTemplateRefs(ctx, sql.NullString{String: templateID, Valid: true})
	if err != nil {
		return 0, fmt.Errorf("count template refs: %w", err)
	}
	return int(n), nil
}

func templateFromRow(row Template) (*domain.Template, error) {
	t := &domain.Template{
		ID:     row.ID,
		Name:   row.Name,
		Distro: row.Distro,
		Script: row.Script,
	}
	var err error
	t.CreatedAt, err = time.Parse(timeFormat, row.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("parse created_at for template %s: %w", row.ID, err)
	}
	t.UpdatedAt, err = time.Parse(timeFormat, row.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("parse updated_at for template %s: %w", row.ID, err)
	}
	return t, nil
}

// --- SnapshotStore ---

func (s *Store) CreateSnapshot(ctx context.Context, snap *domain.Snapshot) error {
	err := s.q.InsertSnapshot(ctx, InsertSnapshotParams{
		ID:        snap.ID,
		VmID:      snap.VMID,
		Name:      snap.Name,
		CreatedAt: snap.CreatedAt.UTC().Format(timeFormat),
	})
	return mapUnique(err, "snapshot "+snap.Name)
}

func (s *Store) GetSnapshot(ctx context.Context, id string) (*domain.Snapshot, error) {
	row, err := s.q.GetSnapshot(ctx, id)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return snapshotFromRow(row), nil
}

func (s *Store) GetSnapshotByName(ctx context.Context, vmID, name string) (*domain.Snapshot, error) {
	row, err := s.q.GetSnapshotByName(ctx, GetSnapshotByNameParams{VmID: vmID, Name: name})
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return snapshotFromRow(row), nil
}

func (s *Store) ListSnapshots(ctx context.Context, vmID string) ([]*domain.Snapshot, error) {
	rows, err := s.q.ListSnapshotsByVM(ctx, vmID)
	if err != nil {
		return nil, err
	}
	result := make([]*domain.Snapshot, len(rows))
	for i, r := range rows {
		result[i] = snapshotFromRow(r)
	}
	return result, nil
}

func (s *Store) DeleteSnapshot(ctx context.Context, id string) error {
	return s.q.DeleteSnapshotByID(ctx, id)
}

func snapshotFromRow(row Snapshot) *domain.Snapshot {
	t, _ := time.Parse(timeFormat, row.CreatedAt)
	return &domain.Snapshot{
		ID:        row.ID,
		VMID:      row.VmID,
		Name:      row.Name,
		CreatedAt: t,
	}
}

// --- domain.VirtualNetworkStore ---

func (s *Store) CreateNetwork(ctx context.Context, n *domain.VirtualNetwork) error {
	rulesJSON := "[]"
	if len(n.FirewallRules) > 0 {
		b, err := json.Marshal(n.FirewallRules)
		if err != nil {
			return fmt.Errorf("marshal firewall rules: %w", err)
		}
		rulesJSON = string(b)
	}
	var vpnExpose int64
	if n.VPNExpose {
		vpnExpose = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO networks (id, node_id, name, cidr, gateway, bridge_name, isolation, vpn_expose, firewall_rules, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.NodeID, n.Name, n.CIDR, n.Gateway, n.BridgeName,
		string(n.Isolation), vpnExpose, rulesJSON, n.CreatedAt.UTC().Format(timeFormat),
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return domain.ErrAlreadyExists
		}
		return fmt.Errorf("insert network: %w", err)
	}
	return nil
}

func (s *Store) GetNetwork(ctx context.Context, id string) (*domain.VirtualNetwork, error) {
	return s.scanNetwork(ctx,
		`SELECT id, node_id, name, cidr, gateway, bridge_name, isolation, vpn_expose, firewall_rules, created_at
		 FROM networks WHERE id = ?`, id)
}

func (s *Store) GetNetworkByName(ctx context.Context, name string) (*domain.VirtualNetwork, error) {
	return s.scanNetwork(ctx,
		`SELECT id, node_id, name, cidr, gateway, bridge_name, isolation, vpn_expose, firewall_rules, created_at
		 FROM networks WHERE name = ?`, name)
}

func (s *Store) ResolveNetwork(ctx context.Context, ref string) (*domain.VirtualNetwork, error) {
	return s.scanNetwork(ctx,
		`SELECT id, node_id, name, cidr, gateway, bridge_name, isolation, vpn_expose, firewall_rules, created_at
		 FROM networks WHERE id = ? OR name = ?`, ref, ref)
}

func (s *Store) ListNetworks(ctx context.Context) ([]*domain.VirtualNetwork, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, node_id, name, cidr, gateway, bridge_name, isolation, vpn_expose, firewall_rules, created_at
		 FROM networks ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list networks: %w", err)
	}
	defer rows.Close()
	var out []*domain.VirtualNetwork
	for rows.Next() {
		n, err := scanNetworkRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) UpdateNetworkPolicy(ctx context.Context, id string, isolation domain.NetworkIsolationMode, vpnExpose bool, rules []domain.FirewallRule) error {
	rulesJSON := "[]"
	if len(rules) > 0 {
		b, err := json.Marshal(rules)
		if err != nil {
			return fmt.Errorf("marshal firewall rules: %w", err)
		}
		rulesJSON = string(b)
	}
	var vpnVal int64
	if vpnExpose {
		vpnVal = 1
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE networks SET isolation = ?, vpn_expose = ?, firewall_rules = ? WHERE id = ?`,
		string(isolation), vpnVal, rulesJSON, id,
	)
	if err != nil {
		return fmt.Errorf("update network policy: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteNetwork(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM networks WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete network: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (s *Store) CountVMsInNetwork(ctx context.Context, networkID string) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM vms WHERE network_id = ?`, networkID).Scan(&count); err != nil {
		return 0, fmt.Errorf("count vms in network: %w", err)
	}
	return count, nil
}

func (s *Store) scanNetwork(ctx context.Context, query string, args ...any) (*domain.VirtualNetwork, error) {
	row := s.db.QueryRowContext(ctx, query, args...)
	n, err := scanNetworkRow(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return n, nil
}

func scanNetworkRow(s interface{ Scan(...any) error }) (*domain.VirtualNetwork, error) {
	var n domain.VirtualNetwork
	var isolation, rulesJSON, createdAt string
	var vpnExpose int64
	if err := s.Scan(
		&n.ID, &n.NodeID, &n.Name, &n.CIDR, &n.Gateway, &n.BridgeName,
		&isolation, &vpnExpose, &rulesJSON, &createdAt,
	); err != nil {
		return nil, err
	}
	n.Isolation = domain.NetworkIsolationMode(isolation)
	n.VPNExpose = vpnExpose != 0
	if rulesJSON != "" && rulesJSON != "[]" {
		if err := json.Unmarshal([]byte(rulesJSON), &n.FirewallRules); err != nil {
			return nil, fmt.Errorf("unmarshal firewall rules for %s: %w", n.ID, err)
		}
	}
	if n.FirewallRules == nil {
		n.FirewallRules = []domain.FirewallRule{}
	}
	t, err := time.Parse(timeFormat, createdAt)
	if err != nil {
		return nil, fmt.Errorf("parse created_at for network %s: %w", n.ID, err)
	}
	n.CreatedAt = t
	return &n, nil
}

// marshalEndpoints encodes a VM's endpoints for the endpoints column, "" for none.
func marshalEndpoints(eps []domain.VMEndpoint) string {
	if len(eps) == 0 {
		return ""
	}
	b, _ := json.Marshal(eps)
	return string(b)
}

// unmarshalEndpoints decodes the endpoints column, nil for none.
func unmarshalEndpoints(s string) []domain.VMEndpoint {
	if s == "" || s == "[]" {
		return nil
	}
	var eps []domain.VMEndpoint
	if json.Unmarshal([]byte(s), &eps) != nil {
		return nil
	}
	return eps
}
