// SPDX-License-Identifier: Apache-2.0
package postgres

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Compile-time interface checks.
var (
	_ domain.VMStore             = (*Store)(nil)
	_ domain.DriveStore          = (*Store)(nil)
	_ domain.DeviceStore         = (*Store)(nil)
	_ domain.TemplateStore       = (*Store)(nil)
	_ domain.SnapshotStore       = (*Store)(nil)
	_ domain.VirtualNetworkStore = (*Store)(nil)
)

//go:embed migrations/*.sql
var embedMigrations embed.FS

// Store implements domain.VMStore, DriveStore, DeviceStore, and TemplateStore
// backed by PostgreSQL.
type Store struct {
	db *sql.DB
}

// Open opens a PostgreSQL database and runs migrations.
func Open(dsn string) (*Store, error) {
	sqldb, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}

	sqldb.SetMaxOpenConns(25)
	sqldb.SetMaxIdleConns(5)
	sqldb.SetConnMaxLifetime(5 * time.Minute)

	if err := sqldb.Ping(); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	if err := runMigrations(sqldb); err != nil {
		sqldb.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	s := &Store{db: sqldb}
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
	provider, err := goose.NewProvider(goose.DialectPostgres, db, fsys)
	if err != nil {
		return fmt.Errorf("goose provider: %w", err)
	}
	if _, err := provider.Up(context.Background()); err != nil {
		return fmt.Errorf("goose up: %w", err)
	}
	return nil
}

// --- domain.VMStore ---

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
	var templateID, scriptOverride sql.NullString
	if vm.TemplateID != "" {
		templateID = sql.NullString{String: vm.TemplateID, Valid: true}
	}
	if vm.ScriptOverride != "" {
		scriptOverride = sql.NullString{String: vm.ScriptOverride, Valid: true}
	}

	envJSON := "{}"
	if len(vm.Env) > 0 {
		b, _ := json.Marshal(vm.Env)
		envJSON = string(b)
	}
	sharesJSON := ""
	if len(vm.Shares) > 0 {
		b, _ := json.Marshal(vm.Shares)
		sharesJSON = string(b)
	}
	labelsJSON := ""
	if len(vm.Labels) > 0 {
		b, _ := json.Marshal(vm.Labels)
		labelsJSON = string(b)
	}
	gidsJSON := ""
	if len(vm.AdditionalGIDs) > 0 {
		b, _ := json.Marshal(vm.AdditionalGIDs)
		gidsJSON = string(b)
	}
	healthCheck, err := marshalHealthCheck(vm.HealthCheck)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO vms (id, node_id, owner, name, image, runtime, state, created_at, ip, gateway, netns_path, network_id,
			dns_servers, dns_search, root_size, cores, memory_gib, idle_timeout_sec, max_duration_sec, restart_policy, restart_strategy, shell,
			init, template_id, script_override, env, shares, stopped_ttl_sec, stop_grace_sec, restart_max_tries, health_check, nested_containers, runs_as,
			secrets_expected, memory_mib, labels, container_user, additional_gids, allow_root, allow_root_reason, project_id, endpoints, device_classes, creator)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36,$37,$38,$39,$40,$41,$42,$43,$44)`,
		vm.ID, vm.NodeID, vm.Owner, vm.Name, vm.Image, vm.Runtime, string(vm.State), vm.CreatedAt.UTC(),
		vm.IP, vm.Gateway, vm.NetNSPath, vm.NetworkID, dnsServers, dnsSearch, vm.RootSize,
		vm.Cores, domain.MiBToGiBCeil(vm.MemoryMiB), vm.IdleTimeoutSec, vm.MaxDurationSec,
		string(vm.RestartPolicy), string(vm.RestartStrategy), vm.Shell,
		vm.Init, templateID, scriptOverride, envJSON, sharesJSON, vm.StoppedTTLSec, vm.StopGraceSec, vm.RestartMaxTries, healthCheck, vm.NestedContainers, vm.RunsAs,
		vm.SecretsExpected, vm.MemoryMiB, labelsJSON, vm.User, gidsJSON, vm.AllowRoot, vm.AllowRootReason, vm.ProjectID, marshalEndpoints(vm.Endpoints), marshalClasses(vm.DeviceClasses), vm.Creator,
	)
	if err != nil {
		return mapUnique(err, "VM "+vm.Name)
	}
	for _, tag := range vm.Tags {
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO vm_tags (vm_id, tag) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
			vm.ID, tag); err != nil {
			return fmt.Errorf("insert tag %q: %w", tag, err)
		}
	}
	return nil
}

func (s *Store) Get(ctx context.Context, id string) (*domain.VM, error) {
	return s.scanVM(ctx, `SELECT `+vmCols+` FROM vms WHERE id = $1`, id)
}

func (s *Store) GetByName(ctx context.Context, name string) (*domain.VM, error) {
	return s.scanVM(ctx, `SELECT `+vmCols+` FROM vms WHERE name = $1`, name)
}

func (s *Store) Resolve(ctx context.Context, ref string) (*domain.VM, error) {
	return s.scanVM(ctx, `SELECT `+vmCols+` FROM vms WHERE id = $1 OR name = $2`, ref, ref)
}

func (s *Store) List(ctx context.Context, filter domain.VMFilter) ([]*domain.VM, error) {
	if len(filter.Tags) > 0 {
		return s.listByTags(ctx, filter.Tags, filter.TagMatch, filter.NodeID)
	}
	var rows *sql.Rows
	var err error
	if filter.NodeID != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT `+vmCols+` FROM vms WHERE node_id = $1 ORDER BY created_at DESC`, filter.NodeID)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT `+vmCols+` FROM vms ORDER BY created_at DESC`)
	}
	if err != nil {
		return nil, fmt.Errorf("list vms: %w", err)
	}
	defer rows.Close()
	return s.collectVMs(ctx, rows)
}

func (s *Store) listByTags(ctx context.Context, tags []string, matchMode, nodeID string) ([]*domain.VM, error) {
	placeholders := make([]string, len(tags))
	args := make([]any, len(tags))
	for i, t := range tags {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = t
	}
	inClause := strings.Join(placeholders, ",")
	nodeClause := ""
	if nodeID != "" {
		args = append(args, nodeID)
		nodeClause = fmt.Sprintf(" AND v.node_id = $%d", len(args))
	}

	var query string
	if matchMode == "any" {
		query = `SELECT DISTINCT ` + vmColsPrefixed + ` FROM vms v JOIN vm_tags t ON v.id = t.vm_id
			WHERE t.tag IN (` + inClause + `)` + nodeClause + ` ORDER BY v.created_at DESC`
	} else {
		args = append(args, len(tags))
		query = `SELECT ` + vmColsPrefixed + ` FROM vms v JOIN vm_tags t ON v.id = t.vm_id
			WHERE t.tag IN (` + inClause + `)` + nodeClause + `
			GROUP BY ` + vmColsPrefixed + ` HAVING COUNT(DISTINCT t.tag) = $` + fmt.Sprintf("%d", len(args)) + `
			ORDER BY v.created_at DESC`
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list vms by tags: %w", err)
	}
	defer rows.Close()
	return s.collectVMs(ctx, rows)
}

func (s *Store) UpdateState(ctx context.Context, id string, state domain.VMState, now time.Time) error {
	ts := now.UTC()
	var err error
	switch state {
	case domain.VMStateRunning:
		_, err = s.db.ExecContext(ctx,
			`UPDATE vms SET state = 'running', started_at = $1, paused = FALSE WHERE id = $2`, ts, id)
	case domain.VMStateStopped:
		_, err = s.db.ExecContext(ctx,
			`UPDATE vms SET state = 'stopped', stopped_at = $1, paused = FALSE WHERE id = $2`, ts, id)
	case domain.VMStateCreated:
		_, err = s.db.ExecContext(ctx,
			`UPDATE vms SET state = 'created', started_at = NULL, stopped_at = NULL, paused = FALSE WHERE id = $1`, id)
	default:
		return fmt.Errorf("unknown state: %s", state)
	}
	return err
}

// SetOwnerIf implements domain.VMStore.
func (s *Store) SetOwnerIf(ctx context.Context, id, expected, owner string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE vms SET owner = $1 WHERE id = $2 AND owner = $3 AND state <> $4`, owner, id, expected, string(domain.VMStateRunning))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) UpdateStopGrace(ctx context.Context, id string, graceSec int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET stop_grace_sec = $1 WHERE id = $2`, graceSec, id)
	return err
}

func (s *Store) UpdateRestartMaxTries(ctx context.Context, id string, maxTries int) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE vms SET restart_max_tries = $1, restart_tries = 0, restart_gave_up = FALSE WHERE id = $2`, maxTries, id)
	return err
}

func (s *Store) SetRestartTries(ctx context.Context, id string, tries int, gaveUp bool) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE vms SET restart_tries = $1, restart_gave_up = $2 WHERE id = $3`, tries, gaveUp, id)
	return err
}

func (s *Store) UpdateHealthCheck(ctx context.Context, id string, check *domain.HealthCheck) error {
	checkJSON, err := marshalHealthCheck(check)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE vms SET health_check = $1 WHERE id = $2`, checkJSON, id)
	return err
}

func (s *Store) SetHealthStatus(ctx context.Context, id string, status domain.HealthStatus) error {
	b, err := json.Marshal(status)
	if err != nil {
		return fmt.Errorf("marshal health status: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `UPDATE vms SET health_status = $1 WHERE id = $2`, string(b), id)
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
	var d sql.NullTime
	if deadline != nil {
		d = sql.NullTime{Time: deadline.UTC(), Valid: true}
	}
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET drain_deadline = $1, stop_hold = $2 WHERE id = $3`, d, hold, id)
	return err
}

func (s *Store) SetHold(ctx context.Context, id string, h domain.VMHold) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET held = $1, hold_generation = $2, hold_id = $3, hold_reason = $4, held_by = $5 WHERE id = $6`,
		h.Held, h.Generation, h.ID, h.Reason, h.By, id)
	return err
}

func (s *Store) SetPaused(ctx context.Context, id string, paused bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET paused = $1 WHERE id = $2`, paused, id)
	return err
}

func (s *Store) RecordExit(ctx context.Context, id string, exitCode *int, reason, detail string, stoppedAt time.Time) error {
	var code sql.NullInt64
	if exitCode != nil {
		code = sql.NullInt64{Int64: int64(*exitCode), Valid: true}
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE vms SET state = 'stopped', stopped_at = $1, last_exit_code = $2, exit_reason = $3, exit_detail = $4, drain_deadline = NULL, paused = FALSE WHERE id = $5`,
		stoppedAt.UTC(), code, reason, domain.CleanExitDetail(detail), id)
	return err
}

func (s *Store) ClearExit(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET last_exit_code = NULL, exit_reason = '', exit_detail = '' WHERE id = $1`, id)
	return err
}

func (s *Store) UpdateRootSize(ctx context.Context, id string, rootSize int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET root_size = $1 WHERE id = $2`, rootSize, id)
	return err
}

func (s *Store) UpdateRestartPolicy(ctx context.Context, id string, policy domain.RestartPolicy, strategy domain.RestartStrategy) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE vms SET restart_policy = $1, restart_strategy = $2 WHERE id = $3`,
		string(policy), string(strategy), id)
	return err
}

func (s *Store) UpdateShell(ctx context.Context, id, shell string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET shell = $1 WHERE id = $2`, shell, id)
	return err
}

func (s *Store) UpdateEnv(ctx context.Context, id string, env map[string]string) error {
	envJSON := "{}"
	if len(env) > 0 {
		b, _ := json.Marshal(env)
		envJSON = string(b)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET env = $1 WHERE id = $2`, envJSON, id)
	return err
}

func (s *Store) UpdateShares(ctx context.Context, id string, shares []string) error {
	sharesJSON := ""
	if len(shares) > 0 {
		b, _ := json.Marshal(shares)
		sharesJSON = string(b)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET shares = $1 WHERE id = $2`, sharesJSON, id)
	return err
}

func (s *Store) UpdateImage(ctx context.Context, id, image, templateID string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE vms SET image = $1, template_id = $2 WHERE id = $3",
		image, sql.NullString{String: templateID, Valid: templateID != ""}, id)
	return err
}

func (s *Store) UpdateImageAndRoot(ctx context.Context, id, image, templateID string, allowRoot bool, allowRootReason string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE vms SET image = $1, template_id = $2, allow_root = $3, allow_root_reason = $4 WHERE id = $5",
		image, sql.NullString{String: templateID, Valid: templateID != ""}, allowRoot, allowRootReason, id)
	return err
}

func (s *Store) UpdateResources(ctx context.Context, id string, cores, memoryMiB int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET cores = $1, memory_mib = $2, memory_gib = $3 WHERE id = $4`, cores, memoryMiB, domain.MiBToGiBCeil(memoryMiB), id)
	return err
}

func (s *Store) UpdateNetwork(ctx context.Context, id, ip, gateway, netnsPath string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE vms SET ip = $1, gateway = $2, netns_path = $3 WHERE id = $4`,
		ip, gateway, netnsPath, id)
	return err
}

func (s *Store) SetTags(ctx context.Context, vmID string, tags []string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vm_tags WHERE vm_id = $1`, vmID); err != nil {
		return fmt.Errorf("delete tags: %w", err)
	}
	for _, tag := range tags {
		if _, err := s.db.ExecContext(ctx,
			`INSERT INTO vm_tags (vm_id, tag) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
			vmID, tag); err != nil {
			return fmt.Errorf("insert tag %q: %w", tag, err)
		}
	}
	return nil
}

func (s *Store) Delete(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM vms WHERE id = $1`, id)
	return err
}

// --- domain.DriveStore ---

func (s *Store) CreateDrive(ctx context.Context, d *domain.Drive) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO drives (id, node_id, owner, name, size_bytes, mount_path, created_at, tier, pin_hot, tier_updated_at, tags)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		d.ID, d.NodeID, d.Owner, d.Name, int64(d.SizeBytes), d.MountPath, d.CreatedAt.UTC(),
		string(d.EffectiveTier()), d.PinHot, d.TierUpdatedAt, marshalDriveTags(d.Tags)); err != nil {
		return mapUnique(err, "drive "+d.Name)
	}
	for _, a := range d.Attachments {
		if err := insertDriveAttachment(ctx, tx, d.ID, a.VMID, a.ReadOnly); err != nil {
			return fmt.Errorf("attach drive to VM %s: %w", a.VMID, err)
		}
	}
	return tx.Commit()
}

func (s *Store) GetDrive(ctx context.Context, id string) (*domain.Drive, error) {
	return s.scanDrive(ctx, `SELECT `+driveCols+` FROM drives WHERE id = $1`, id)
}

func (s *Store) GetDriveByName(ctx context.Context, name string) (*domain.Drive, error) {
	return s.scanDrive(ctx, `SELECT `+driveCols+` FROM drives WHERE name = $1`, name)
}

func (s *Store) ResolveDrive(ctx context.Context, ref string) (*domain.Drive, error) {
	return s.scanDrive(ctx, `SELECT `+driveCols+` FROM drives WHERE id = $1 OR name = $2`, ref, ref)
}

func (s *Store) ListDrives(ctx context.Context) ([]*domain.Drive, error) {
	return s.queryDrives(ctx, `SELECT `+driveCols+` FROM drives ORDER BY created_at DESC`)
}

// queryDrives runs a drive query and loads every result's attachments.
func (s *Store) queryDrives(ctx context.Context, query string, args ...any) ([]*domain.Drive, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var drives []*domain.Drive
	for rows.Next() {
		d, err := scanDriveRow(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		drives = append(drives, d)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, d := range drives {
		if err := s.loadDriveAttachments(ctx, d); err != nil {
			return nil, err
		}
	}
	return drives, nil
}

func (s *Store) loadDriveAttachments(ctx context.Context, d *domain.Drive) error {
	rows, err := s.db.QueryContext(ctx,
		`SELECT vm_id, read_only FROM drive_attachments WHERE drive_id = $1 ORDER BY vm_id`, d.ID)
	if err != nil {
		return fmt.Errorf("load drive attachments: %w", err)
	}
	defer rows.Close()
	d.Attachments = nil
	for rows.Next() {
		var a domain.DriveAttachment
		if err := rows.Scan(&a.VMID, &a.ReadOnly); err != nil {
			return fmt.Errorf("scan drive attachment: %w", err)
		}
		d.Attachments = append(d.Attachments, a)
	}
	return rows.Err()
}

func (s *Store) AttachDrive(ctx context.Context, driveID, vmID string, readOnly bool) error {
	return insertDriveAttachment(ctx, s.db, driveID, vmID, readOnly)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// mapUnique turns a unique or primary-key violation (SQLSTATE 23505) from an
// insert into domain.ErrAlreadyExists, as the SQLite store does. Other errors
// (and nil) pass through.
func mapUnique(err error, what string) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("%s: %w", what, domain.ErrAlreadyExists)
	}
	return err
}

// insertDriveAttachment adds one attachment row. A second writable
// attachment (idx_drive_attachments_one_writer) maps to
// domain.ErrDriveAttached; attaching the same VM twice (primary key) maps
// to domain.ErrValidation.
func insertDriveAttachment(ctx context.Context, db execer, driveID, vmID string, readOnly bool) error {
	_, err := db.ExecContext(ctx,
		`INSERT INTO drive_attachments (drive_id, vm_id, read_only) VALUES ($1,$2,$3)`, driveID, vmID, readOnly)
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		switch pgErr.ConstraintName {
		case "idx_drive_attachments_one_writer":
			return fmt.Errorf("drive already has a writable attachment: %w", domain.ErrDriveAttached)
		case "drive_attachments_pkey":
			return fmt.Errorf("drive is already attached to VM %s: %w", vmID, domain.ErrValidation)
		}
	}
	return err
}

func (s *Store) DetachDrive(ctx context.Context, driveID, vmID string) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM drive_attachments WHERE drive_id = $1 AND vm_id = $2`, driveID, vmID)
	return err
}

func (s *Store) DetachAllDrives(ctx context.Context, vmID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM drive_attachments WHERE vm_id = $1`, vmID)
	return err
}

func (s *Store) GetDrivesByVM(ctx context.Context, vmID string) ([]*domain.Drive, error) {
	return s.queryDrives(ctx, `SELECT `+driveColsQualified+` FROM drives d
		JOIN drive_attachments a ON a.drive_id = d.id WHERE a.vm_id = $1 ORDER BY d.name`, vmID)
}

func (s *Store) DeleteDrive(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM drives WHERE id = $1`, id)
	return err
}

// UpdateDriveTier records the drive's storage tier and when it changed. A
// committed PostgreSQL transaction is durable (synchronous_commit on, the
// default), as the port requires.
func (s *Store) UpdateDriveTier(ctx context.Context, id string, tier domain.DriveTier, updatedAt time.Time) error {
	if tier == "" {
		tier = domain.DriveTierHot
	}
	return s.updateDrive(ctx, id, `UPDATE drives SET tier = $1, tier_updated_at = $2 WHERE id = $3`,
		string(tier), updatedAt.UTC(), id)
}

// UpdateDriveSize records the drive's new size in bytes.
func (s *Store) UpdateDriveSize(ctx context.Context, id string, sizeBytes uint64) error {
	return s.updateDrive(ctx, id, `UPDATE drives SET size_bytes = $1 WHERE id = $2`, int64(sizeBytes), id)
}

// UpdateDrivePinHot sets whether idle tiering must leave the drive hot.
func (s *Store) UpdateDrivePinHot(ctx context.Context, id string, pinHot bool) error {
	return s.updateDrive(ctx, id, `UPDATE drives SET pin_hot = $1 WHERE id = $2`, pinHot, id)
}

// UpdateDriveCredentialCustody sets the drive's credential protection and
// bound VM.
func (s *Store) UpdateDriveCredentialCustody(ctx context.Context, id string, protected bool, vmID string) error {
	return s.updateDrive(ctx, id, `UPDATE drives SET credential_protected = $1, credential_vm_id = $2 WHERE id = $3`,
		protected, vmID, id)
}

// UpdateDriveOwner replaces the drive's owner and tags.
func (s *Store) UpdateDriveOwner(ctx context.Context, id, owner string, tags []string) error {
	return s.updateDrive(ctx, id, `UPDATE drives SET owner = $1, tags = $2 WHERE id = $3`, owner, marshalDriveTags(tags), id)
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
	res, err := s.db.ExecContext(ctx, query, args...)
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

// --- domain.DeviceStore ---

func marshalClasses(c []domain.DeviceClass) string {
	if len(c) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(c)
	return string(b)
}

func (s *Store) CreateDevice(ctx context.Context, d *domain.Device) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO devices (id, name, host_path, container_path, permissions, gid, vm_id, created_at, class, shared, physical_key) VALUES ($1,$2,$3,$4,$5,$6,NULL,$7,$8,$9,$10)`,
		d.ID, d.Name, d.HostPath, d.ContainerPath, d.Permissions, int64(d.GID), d.CreatedAt.UTC(), string(d.Class), d.Shared, d.PhysicalKey)
	if err != nil {
		return err
	}
	if d.VMID != "" {
		if err := s.AttachDevice(ctx, d.ID, d.VMID); err != nil {
			s.db.ExecContext(context.WithoutCancel(ctx), `DELETE FROM devices WHERE id = $1`, d.ID) //nolint:errcheck // best-effort rollback
			return err
		}
	}
	return nil
}

func (s *Store) GetDevice(ctx context.Context, id string) (*domain.Device, error) {
	return s.scanDevice(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = $1`, id)
}

func (s *Store) GetDeviceByName(ctx context.Context, name string) (*domain.Device, error) {
	return s.scanDevice(ctx, `SELECT `+deviceCols+` FROM devices WHERE name = $1`, name)
}

func (s *Store) ResolveDevice(ctx context.Context, ref string) (*domain.Device, error) {
	return s.scanDevice(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = $1 OR name = $2 ORDER BY id = $1 DESC LIMIT 1`, ref, ref)
}

func (s *Store) ListDevices(ctx context.Context) ([]*domain.Device, error) {
	return s.queryDevices(ctx, `SELECT `+deviceCols+` FROM devices ORDER BY created_at DESC`)
}

// AttachDevice attaches in one transaction, serialized per physical device by
// an advisory lock, refusing when the physical device is held exclusively by
// another VM, or the device is exclusive and the physical device is held by
// another VM through any mapping.
func (s *Store) AttachDevice(ctx context.Context, deviceID, vmID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	var key string
	var shared bool
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(NULLIF(physical_key, ''), host_path), shared FROM devices WHERE id = $1`, deviceID).
		Scan(&key, &shared); err != nil {
		if err == sql.ErrNoRows {
			return domain.ErrNotFound
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('nexus-device:' || $1))`, key); err != nil {
		return err
	}
	var holder string
	err = tx.QueryRowContext(ctx, `
		SELECT a.vm_id FROM device_attachments a JOIN devices o ON o.id = a.device_id
		WHERE COALESCE(NULLIF(o.physical_key, ''), o.host_path) = $1 AND a.vm_id <> $2 AND (NOT o.shared OR NOT $3)
		LIMIT 1`, key, vmID, shared).Scan(&holder)
	switch {
	case err == nil:
		return fmt.Errorf("physical device %s held by VM %s: %w", key, holder, domain.ErrDeviceAttached)
	case err != sql.ErrNoRows:
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO device_attachments (device_id, vm_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, deviceID, vmID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DetachDevice(ctx context.Context, deviceID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM device_attachments WHERE device_id = $1`, deviceID)
	return err
}

func (s *Store) DetachDeviceFromVM(ctx context.Context, deviceID, vmID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM device_attachments WHERE device_id = $1 AND vm_id = $2`, deviceID, vmID)
	return err
}

func (s *Store) DetachAllDevices(ctx context.Context, vmID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM device_attachments WHERE vm_id = $1`, vmID)
	return err
}

func (s *Store) GetDevicesByVM(ctx context.Context, vmID string) ([]*domain.Device, error) {
	return s.queryDevices(ctx, `SELECT `+deviceCols+` FROM devices WHERE id IN (SELECT device_id FROM device_attachments WHERE vm_id = $1) ORDER BY host_path`, vmID)
}

func (s *Store) SetVMDeviceClasses(ctx context.Context, vmID string, classes []domain.DeviceClass) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET device_classes = $1 WHERE id = $2`, marshalClasses(classes), vmID)
	return err
}

func (s *Store) queryDevices(ctx context.Context, q string, args ...any) ([]*domain.Device, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	var devices []*domain.Device
	for rows.Next() {
		d, err := scanDeviceRow(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, d := range devices {
		if err := s.loadDeviceVMs(ctx, d); err != nil {
			return nil, err
		}
	}
	return devices, nil
}

func (s *Store) loadDeviceVMs(ctx context.Context, d *domain.Device) error {
	rows, err := s.db.QueryContext(ctx, `SELECT vm_id FROM device_attachments WHERE device_id = $1 ORDER BY vm_id`, d.ID)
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

func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE id = $1`, id)
	return err
}

// --- domain.TemplateStore ---

func (s *Store) CreateTemplate(ctx context.Context, t *domain.Template) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO templates (id, name, distro, script, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		t.ID, t.Name, t.Distro, t.Script, t.CreatedAt.UTC(), t.UpdatedAt.UTC())
	return mapUnique(err, "template "+t.Name)
}

func (s *Store) GetTemplate(ctx context.Context, id string) (*domain.Template, error) {
	return s.scanTemplate(ctx, `SELECT `+templateCols+` FROM templates WHERE id = $1`, id)
}

func (s *Store) GetTemplateByName(ctx context.Context, name string) (*domain.Template, error) {
	return s.scanTemplate(ctx, `SELECT `+templateCols+` FROM templates WHERE name = $1`, name)
}

func (s *Store) GetTemplateByDistro(ctx context.Context, distro string) (*domain.Template, error) {
	return s.scanTemplate(ctx, `SELECT `+templateCols+` FROM templates WHERE distro = $1`, distro)
}

func (s *Store) ResolveTemplate(ctx context.Context, ref string) (*domain.Template, error) {
	return s.scanTemplate(ctx, `SELECT `+templateCols+` FROM templates WHERE id = $1 OR name = $2`, ref, ref)
}

func (s *Store) ListTemplates(ctx context.Context) ([]*domain.Template, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+templateCols+` FROM templates ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var templates []*domain.Template
	for rows.Next() {
		t, err := scanTemplateRow(rows)
		if err != nil {
			return nil, err
		}
		templates = append(templates, t)
	}
	return templates, rows.Err()
}

func (s *Store) UpdateTemplate(ctx context.Context, id string, name, distro, script string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE templates SET name = $1, distro = $2, script = $3, updated_at = $4 WHERE id = $5`,
		name, distro, script, time.Now().UTC(), id)
	return err
}

func (s *Store) DeleteTemplate(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM templates WHERE id = $1`, id)
	return err
}

func (s *Store) CountTemplateRefs(ctx context.Context, templateID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM vms WHERE template_id = $1 AND init = TRUE`, templateID).Scan(&n)
	return n, err
}

func (s *Store) UpdateRunsAs(ctx context.Context, id, runsAs string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET runs_as = $1 WHERE id = $2`, runsAs, id)
	return err
}

func (s *Store) SetSecretsExpected(ctx context.Context, id string, expected bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vms SET secrets_expected = $1 WHERE id = $2`, expected, id)
	return err
}

// --- Column lists ---

const vmCols = `id, node_id, owner, name, image, runtime, state, created_at, started_at, stopped_at,
	ip, gateway, netns_path, network_id, dns_servers, dns_search, root_size, cores, memory_mib, idle_timeout_sec, max_duration_sec,
	restart_policy, restart_strategy, shell, init, template_id, script_override, env, shares,
	stopped_ttl_sec, last_exit_code, exit_reason, exit_detail, stop_grace_sec, drain_deadline, stop_hold, held, paused, hold_generation, hold_id, hold_reason, held_by,
	health_check, health_status, restart_max_tries, restart_tries, restart_gave_up, nested_containers, runs_as, secrets_expected, labels,
	container_user, additional_gids, allow_root, allow_root_reason, project_id, endpoints, device_classes, creator`

const vmColsPrefixed = `v.id, v.node_id, v.owner, v.name, v.image, v.runtime, v.state, v.created_at, v.started_at, v.stopped_at,
	v.ip, v.gateway, v.netns_path, v.network_id, v.dns_servers, v.dns_search, v.root_size, v.cores, v.memory_mib, v.idle_timeout_sec, v.max_duration_sec,
	v.restart_policy, v.restart_strategy, v.shell, v.init, v.template_id, v.script_override, v.env, v.shares,
	v.stopped_ttl_sec, v.last_exit_code, v.exit_reason, v.exit_detail, v.stop_grace_sec, v.drain_deadline, v.stop_hold, v.held, v.paused, v.hold_generation, v.hold_id, v.hold_reason, v.held_by,
	v.health_check, v.health_status, v.restart_max_tries, v.restart_tries, v.restart_gave_up, v.nested_containers, v.runs_as, v.secrets_expected, v.labels,
	v.container_user, v.additional_gids, v.allow_root, v.allow_root_reason, v.project_id, v.endpoints, v.device_classes, v.creator`

const driveCols = `id, node_id, owner, name, size_bytes, mount_path, created_at, tier, pin_hot, tier_updated_at, tags, snapshot_space_bytes, snapshot_qgroup, credential_protected, credential_vm_id`

const driveColsQualified = `d.id, d.node_id, d.owner, d.name, d.size_bytes, d.mount_path, d.created_at, d.tier, d.pin_hot, d.tier_updated_at, d.tags, d.snapshot_space_bytes, d.snapshot_qgroup, d.credential_protected, d.credential_vm_id`
const deviceCols = `id, name, host_path, container_path, permissions, gid, created_at, class, shared, physical_key`
const templateCols = `id, name, distro, script, created_at, updated_at`

// --- Scan helpers ---

type scanner interface {
	Scan(dest ...any) error
}

func (s *Store) scanVM(ctx context.Context, query string, args ...any) (*domain.VM, error) {
	row := s.db.QueryRowContext(ctx, query, args...)
	vm, err := scanVMRow(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	vm.Tags, err = s.loadTags(ctx, vm.ID)
	if err != nil {
		return nil, fmt.Errorf("load tags: %w", err)
	}
	return vm, nil
}

func scanVMRow(s scanner) (*domain.VM, error) {
	var vm domain.VM
	var state, restartPolicy, restartStrategy string
	var createdAt time.Time
	var startedAt, stoppedAt, drainDeadline sql.NullTime
	var dnsServers, dnsSearch, templateID, scriptOverride sql.NullString
	var envJSON, sharesJSON, healthCheck, healthStatus, labelsJSON, gidsJSON, endpointsJSON, classesJSON string
	var exitCode sql.NullInt64

	err := s.Scan(
		&vm.ID, &vm.NodeID, &vm.Owner, &vm.Name, &vm.Image, &vm.Runtime, &state, &createdAt,
		&startedAt, &stoppedAt, &vm.IP, &vm.Gateway, &vm.NetNSPath, &vm.NetworkID,
		&dnsServers, &dnsSearch, &vm.RootSize, &vm.Cores, &vm.MemoryMiB, &vm.IdleTimeoutSec, &vm.MaxDurationSec,
		&restartPolicy, &restartStrategy, &vm.Shell, &vm.Init,
		&templateID, &scriptOverride, &envJSON, &sharesJSON,
		&vm.StoppedTTLSec, &exitCode, &vm.ExitReason, &vm.ExitDetail, &vm.StopGraceSec, &drainDeadline, &vm.StopHold, &vm.Held, &vm.Paused, &vm.HoldGeneration, &vm.HoldID, &vm.HoldReason, &vm.HeldBy,
		&healthCheck, &healthStatus, &vm.RestartMaxTries, &vm.RestartTries, &vm.RestartGaveUp, &vm.NestedContainers, &vm.RunsAs, &vm.SecretsExpected, &labelsJSON,
		&vm.User, &gidsJSON, &vm.AllowRoot, &vm.AllowRootReason, &vm.ProjectID, &endpointsJSON, &classesJSON, &vm.Creator,
	)
	if err != nil {
		return nil, err
	}
	if classesJSON != "" && classesJSON != "[]" {
		_ = json.Unmarshal([]byte(classesJSON), &vm.DeviceClasses)
	}
	if exitCode.Valid {
		code := int(exitCode.Int64)
		vm.LastExitCode = &code
	}

	vm.State = domain.VMState(state)
	vm.CreatedAt = createdAt
	vm.RestartPolicy = domain.RestartPolicy(restartPolicy)
	vm.RestartStrategy = domain.RestartStrategy(restartStrategy)
	vm.TemplateID = templateID.String
	vm.ScriptOverride = scriptOverride.String

	if startedAt.Valid {
		t := startedAt.Time
		vm.StartedAt = &t
	}
	if stoppedAt.Valid {
		t := stoppedAt.Time
		vm.StoppedAt = &t
	}
	if drainDeadline.Valid {
		t := drainDeadline.Time
		vm.DrainDeadline = &t
	}
	if dnsServers.Valid || dnsSearch.Valid {
		vm.DNSConfig = &domain.DNSConfig{}
		if dnsServers.Valid {
			json.Unmarshal([]byte(dnsServers.String), &vm.DNSConfig.Servers)
		}
		if dnsSearch.Valid {
			json.Unmarshal([]byte(dnsSearch.String), &vm.DNSConfig.Search)
		}
	}
	if envJSON != "" && envJSON != "{}" {
		json.Unmarshal([]byte(envJSON), &vm.Env)
	}
	if labelsJSON != "" && labelsJSON != "{}" {
		json.Unmarshal([]byte(labelsJSON), &vm.Labels)
	}
	vm.Endpoints = unmarshalEndpoints(endpointsJSON)
	if gidsJSON != "" && gidsJSON != "[]" {
		json.Unmarshal([]byte(gidsJSON), &vm.AdditionalGIDs) //nolint:errcheck
	}
	if healthCheck != "" {
		json.Unmarshal([]byte(healthCheck), &vm.HealthCheck)
	}
	if healthStatus != "" {
		json.Unmarshal([]byte(healthStatus), &vm.Health)
	}
	if sharesJSON != "" && sharesJSON != "[]" {
		json.Unmarshal([]byte(sharesJSON), &vm.Shares)
	}
	return &vm, nil
}

func (s *Store) collectVMs(ctx context.Context, rows *sql.Rows) ([]*domain.VM, error) {
	var vms []*domain.VM
	for rows.Next() {
		vm, err := scanVMRow(rows)
		if err != nil {
			return nil, err
		}
		vm.Tags, err = s.loadTags(ctx, vm.ID)
		if err != nil {
			return nil, fmt.Errorf("load tags: %w", err)
		}
		vms = append(vms, vm)
	}
	return vms, rows.Err()
}

func (s *Store) loadTags(ctx context.Context, vmID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tag FROM vm_tags WHERE vm_id = $1 ORDER BY tag`, vmID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tags []string
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, err
		}
		tags = append(tags, tag)
	}
	return tags, rows.Err()
}

func (s *Store) scanDrive(ctx context.Context, query string, args ...any) (*domain.Drive, error) {
	row := s.db.QueryRowContext(ctx, query, args...)
	d, err := scanDriveRow(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	if err := s.loadDriveAttachments(ctx, d); err != nil {
		return nil, err
	}
	return d, nil
}

func scanDriveRow(s scanner) (*domain.Drive, error) {
	var d domain.Drive
	var sizeBytes, snapSpace int64
	var createdAt time.Time

	var tierAt sql.NullTime
	var tagsJSON string

	if err := s.Scan(&d.ID, &d.NodeID, &d.Owner, &d.Name, &sizeBytes, &d.MountPath, &createdAt,
		&d.Tier, &d.PinHot, &tierAt, &tagsJSON, &snapSpace, &d.SnapshotQgroup, &d.CredentialProtected, &d.CredentialVMID); err != nil {
		return nil, err
	}
	d.SnapshotSpaceBytes = uint64(snapSpace)
	var tags []string
	if err := json.Unmarshal([]byte(tagsJSON), &tags); err != nil {
		return nil, fmt.Errorf("parse tags for drive %s: %w", d.ID, err)
	}
	if len(tags) > 0 {
		d.Tags = tags
	}
	if tierAt.Valid {
		d.TierUpdatedAt = &tierAt.Time
	}
	d.SizeBytes = uint64(sizeBytes)
	d.CreatedAt = createdAt
	return &d, nil
}

func (s *Store) scanDevice(ctx context.Context, query string, args ...any) (*domain.Device, error) {
	list, err := s.queryDevices(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, domain.ErrNotFound
	}
	return list[0], nil
}

func scanDeviceRow(s scanner) (*domain.Device, error) {
	var d domain.Device
	var gid int64
	var class string
	if err := s.Scan(&d.ID, &d.Name, &d.HostPath, &d.ContainerPath, &d.Permissions, &gid, &d.CreatedAt, &class, &d.Shared, &d.PhysicalKey); err != nil {
		return nil, err
	}
	d.GID, d.Class = uint32(gid), domain.DeviceClass(class)
	return &d, nil
}

func (s *Store) scanTemplate(ctx context.Context, query string, args ...any) (*domain.Template, error) {
	row := s.db.QueryRowContext(ctx, query, args...)
	t, err := scanTemplateRow(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return t, nil
}

func scanTemplateRow(s scanner) (*domain.Template, error) {
	var t domain.Template
	var createdAt, updatedAt time.Time

	if err := s.Scan(&t.ID, &t.Name, &t.Distro, &t.Script, &createdAt, &updatedAt); err != nil {
		return nil, err
	}
	t.CreatedAt = createdAt
	t.UpdatedAt = updatedAt
	return &t, nil
}

// --- SnapshotStore ---

func (s *Store) CreateSnapshot(ctx context.Context, snap *domain.Snapshot) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO snapshots (id, vm_id, name, created_at) VALUES ($1, $2, $3, $4)`,
		snap.ID, snap.VMID, snap.Name, snap.CreatedAt)
	return mapUnique(err, "snapshot "+snap.Name)
}

func (s *Store) GetSnapshot(ctx context.Context, id string) (*domain.Snapshot, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, vm_id, name, created_at FROM snapshots WHERE id = $1`, id)
	return scanSnapshotRow(row)
}

func (s *Store) GetSnapshotByName(ctx context.Context, vmID, name string) (*domain.Snapshot, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, vm_id, name, created_at FROM snapshots WHERE vm_id = $1 AND name = $2`,
		vmID, name)
	return scanSnapshotRow(row)
}

func (s *Store) ListSnapshots(ctx context.Context, vmID string) ([]*domain.Snapshot, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, vm_id, name, created_at FROM snapshots WHERE vm_id = $1 ORDER BY created_at`,
		vmID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []*domain.Snapshot
	for rows.Next() {
		snap, err := scanSnapshotRow(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, snap)
	}
	return result, rows.Err()
}

func (s *Store) DeleteSnapshot(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM snapshots WHERE id = $1`, id)
	return err
}

func scanSnapshotRow(s scanner) (*domain.Snapshot, error) {
	var snap domain.Snapshot
	var createdAt time.Time
	if err := s.Scan(&snap.ID, &snap.VMID, &snap.Name, &createdAt); err != nil {
		if err == sql.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	snap.CreatedAt = createdAt
	return &snap, nil
}

// --- domain.VirtualNetworkStore ---

const networkCols = `id, node_id, name, cidr, gateway, bridge_name, isolation, vpn_expose, firewall_rules, created_at`

func (s *Store) CreateNetwork(ctx context.Context, n *domain.VirtualNetwork) error {
	rulesJSON := "[]"
	if len(n.FirewallRules) > 0 {
		b, err := json.Marshal(n.FirewallRules)
		if err != nil {
			return fmt.Errorf("marshal firewall rules: %w", err)
		}
		rulesJSON = string(b)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO networks (`+networkCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10)`,
		n.ID, n.NodeID, n.Name, n.CIDR, n.Gateway, n.BridgeName,
		string(n.Isolation), n.VPNExpose, rulesJSON, n.CreatedAt.UTC(),
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if (errors.As(err, &pgErr) && pgErr.Code == "23505") || strings.Contains(err.Error(), "23505") {
			return domain.ErrAlreadyExists
		}
		return fmt.Errorf("insert network: %w", err)
	}
	return nil
}

func (s *Store) GetNetwork(ctx context.Context, id string) (*domain.VirtualNetwork, error) {
	return s.scanNetwork(ctx, `SELECT `+networkCols+` FROM networks WHERE id = $1`, id)
}

func (s *Store) GetNetworkByName(ctx context.Context, name string) (*domain.VirtualNetwork, error) {
	return s.scanNetwork(ctx, `SELECT `+networkCols+` FROM networks WHERE name = $1`, name)
}

func (s *Store) ResolveNetwork(ctx context.Context, ref string) (*domain.VirtualNetwork, error) {
	return s.scanNetwork(ctx, `SELECT `+networkCols+` FROM networks WHERE id = $1 OR name = $2`, ref, ref)
}

func (s *Store) ListNetworks(ctx context.Context) ([]*domain.VirtualNetwork, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+networkCols+` FROM networks ORDER BY created_at DESC`)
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
	res, err := s.db.ExecContext(ctx,
		`UPDATE networks SET isolation = $1, vpn_expose = $2, firewall_rules = $3::jsonb WHERE id = $4`,
		string(isolation), vpnExpose, rulesJSON, id,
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
	res, err := s.db.ExecContext(ctx, `DELETE FROM networks WHERE id = $1`, id)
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
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM vms WHERE network_id = $1`, networkID).Scan(&count); err != nil {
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

func scanNetworkRow(s scanner) (*domain.VirtualNetwork, error) {
	var n domain.VirtualNetwork
	var isolation string
	var rulesRaw []byte
	var createdAt time.Time
	if err := s.Scan(
		&n.ID, &n.NodeID, &n.Name, &n.CIDR, &n.Gateway, &n.BridgeName,
		&isolation, &n.VPNExpose, &rulesRaw, &createdAt,
	); err != nil {
		return nil, err
	}
	n.Isolation = domain.NetworkIsolationMode(isolation)
	if len(rulesRaw) > 0 && string(rulesRaw) != "[]" {
		if err := json.Unmarshal(rulesRaw, &n.FirewallRules); err != nil {
			return nil, fmt.Errorf("unmarshal firewall rules for %s: %w", n.ID, err)
		}
	}
	if n.FirewallRules == nil {
		n.FirewallRules = []domain.FirewallRule{}
	}
	n.CreatedAt = createdAt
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
