// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/client"
	"github.com/Work-Fort/Nexus/pkg/bytesize"
)

// newDriveSnapshotCmd is "nexus drive snapshot": read-only snapshots of a
// drive that outlive the drive.
func newDriveSnapshotCmd(rt *Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Manage drive snapshots",
		Long: "Drive snapshots are read-only, crash-consistent snapshots of one drive,\n" +
			"kept outside every VM. They outlive their drive. Anyone who may change a\n" +
			"drive may snapshot it and restore its snapshots; only drive:snapshot-admin\n" +
			"may delete a snapshot or change its expiry.",
	}
	cmd.AddCommand(
		newDriveSnapshotListCmd(rt),
		newDriveSnapshotCreateCmd(rt),
		newDriveSnapshotGetCmd(rt),
		newDriveSnapshotRestoreCmd(rt),
		newDriveSnapshotRollbackCmd(rt),
		newDriveSnapshotExpireCmd(rt),
		newDriveSnapshotDeleteCmd(rt),
	)
	return cmd
}

func newDriveSnapshotListCmd(rt *Runtime) *cobra.Command {
	var deleted bool
	cmd := &cobra.Command{
		Use:   "list [<drive>]",
		Short: "List drive snapshots, newest first",
		Long: "List the drive snapshots you may read, newest first, or only one drive's\n" +
			"(a drive's name or ID, also a deleted drive's). --deleted lists deleted\n" +
			"snapshots' records (kept for 90 days) instead.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var drive string
			if len(args) == 1 {
				drive = args[0]
			}
			snaps, err := rt.client().ListDriveSnapshots(cmd.Context(), drive, deleted)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(snaps)
			}
			w := newTabWriter()
			if deleted {
				fmt.Fprintln(w, "ID\tDRIVE\tNAME\tKIND\tCREATED\tDELETED\tBY\tREASON")
				for _, s := range snaps {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, snapshotDriveColumn(s), s.Name, s.Kind,
						formatSnapshotTime(&s.CreatedAt), formatSnapshotTime(s.DeletedAt), s.DeletedBy, s.DeleteReason)
				}
			} else {
				fmt.Fprintln(w, "ID\tDRIVE\tNAME\tKIND\tCREATED\tEXPIRES\tEXCLUSIVE")
				for _, s := range snaps {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, snapshotDriveColumn(s), s.Name, s.Kind,
						formatSnapshotTime(&s.CreatedAt), formatSnapshotExpiry(s.ExpiresAt), formatBytes(s.ExclusiveBytes))
				}
			}
			flushTabWriter(w)
			return nil
		},
	}
	cmd.Flags().BoolVar(&deleted, "deleted", false, "List deleted snapshots' records instead")
	return cmd
}

func newDriveSnapshotCreateCmd(rt *Runtime) *cobra.Command {
	var params client.CreateDriveSnapshotParams
	cmd := &cobra.Command{
		Use:   "create <drive> [<name>]",
		Short: "Take a manual snapshot of a drive",
		Long: "Take a read-only, crash-consistent snapshot of a drive, also while it is\n" +
			"attached writable to a running VM. The name defaults to\n" +
			"manual-<yymmdd-hhmmss>. A manual snapshot never expires unless you give it\n" +
			"--expires-in now, or an admin gives it an expiry later. A cold drive is\n" +
			"staged back first.",
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			params.Drive = args[0]
			if len(args) == 2 {
				params.Name = args[1]
			}
			if params.ExpiresIn != "" {
				if d, err := time.ParseDuration(params.ExpiresIn); err != nil || d <= 0 {
					return fmt.Errorf("--expires-in %q is not a positive duration (for example 72h)", params.ExpiresIn)
				}
			}
			s, err := rt.client().CreateDriveSnapshot(cmd.Context(), params)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(s)
			}
			fmt.Printf("Created snapshot %s (%s) of drive %s\n", s.Name, s.ID, s.DriveName)
			return nil
		},
	}
	cmd.Flags().StringVar(&params.ExpiresIn, "expires-in", "", "Let retention remove the snapshot this long after it is taken (e.g. 72h); default never")
	return cmd
}

func newDriveSnapshotGetCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <id>",
		Short: "Get a drive snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := rt.client().GetDriveSnapshot(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(s)
			}
			w := newTabWriter()
			fmt.Fprintf(w, "ID:\t%s\nName:\t%s\nKind:\t%s\n", s.ID, s.Name, s.Kind)
			fmt.Fprintf(w, "Drive:\t%s (%s)\n", snapshotDriveColumn(*s), s.DriveID)
			fmt.Fprintf(w, "Owner:\t%s\nTags:\t%s\n", driveOwnerColumn(client.Drive{Owner: s.Owner}), strings.Join(s.Tags, ","))
			if s.NodeID != "" {
				fmt.Fprintf(w, "Node:\t%s\n", s.NodeID)
			}
			if s.ScheduleID != "" {
				fmt.Fprintf(w, "Schedule:\t%s\n", s.ScheduleID)
			}
			fmt.Fprintf(w, "Drive Size:\t%s\nExclusive:\t%s\n", formatBytes(s.SizeBytes), formatBytes(s.ExclusiveBytes))
			fmt.Fprintf(w, "Created:\t%s by %s\nExpires:\t%s\n", formatSnapshotTime(&s.CreatedAt), s.CreatedBy, formatSnapshotExpiry(s.ExpiresAt))
			if s.DeletedAt != nil {
				fmt.Fprintf(w, "Deleted:\t%s by %s (%s)\n", formatSnapshotTime(s.DeletedAt), s.DeletedBy, s.DeleteReason)
			}
			flushTabWriter(w)
			return nil
		},
	}
}

func newDriveSnapshotRestoreCmd(rt *Runtime) *cobra.Command {
	var params client.RestoreDriveSnapshotParams
	cmd := &cobra.Command{
		Use:   "restore <id> <new drive>",
		Short: "Restore a drive snapshot as a new drive",
		Long: "Make a new writable drive from a snapshot, also when its drive was\n" +
			"deleted. The new drive has the source drive's size. Its mount path defaults\n" +
			"to the source drive's; give --mount-path once that drive was deleted. The\n" +
			"new drive is checked like any new drive (owner and tags).",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			params.Name = args[1]
			d, err := rt.client().RestoreDriveSnapshot(cmd.Context(), args[0], params)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(d)
			}
			fmt.Printf("Restored drive %s (%s)\n", d.Name, d.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&params.MountPath, "mount-path", "", "Mount path of the new drive (default: the source drive's)")
	cmd.Flags().StringVar(&params.Owner, "owner", "", "Owner of the new drive, as for a new drive")
	cmd.Flags().StringArrayVar(&params.Tags, "tag", nil, "Tag of the new drive (repeatable)")
	cmd.Flags().BoolVar(&params.AllowFullCopy, "allow-full-copy", false,
		"Copy all of the snapshot's data instead of failing when it can't be cloned copy-on-write")
	return cmd
}

func newDriveSnapshotRollbackCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "rollback <id>",
		Short: "Roll a drive back to one of its snapshots",
		Long: "Replace the drive's data with the snapshot's. Every VM the drive is\n" +
			"attached to must be stopped. A pre-rollback snapshot of the current data is\n" +
			"taken first, and newer snapshots stay, so nothing is lost. A cold drive is\n" +
			"staged back first and stays hot.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := rt.client().RollbackDriveSnapshot(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(res)
			}
			fmt.Printf("Rolled back drive %s; its previous data is in snapshot %s (%s)\n",
				res.Drive.Name, res.PreRollbackSnapshot.Name, res.PreRollbackSnapshot.ID)
			return nil
		},
	}
}

// parseSnapshotExpiry reads "never", an RFC 3339 time or a duration from now.
func parseSnapshotExpiry(s string, now time.Time) (*time.Time, error) {
	s = strings.TrimSpace(s)
	if strings.EqualFold(s, "never") {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return &t, nil
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		t := now.Add(d)
		return &t, nil
	}
	return nil, fmt.Errorf("%q is neither \"never\", an RFC 3339 time (2027-01-31T00:00:00Z) nor a duration from now (72h)", s)
}

func newDriveSnapshotExpireCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "expire <id> <time|never>",
		Short: "Change when retention may remove a snapshot (snapshot admins)",
		Long: "Set when retention may remove a snapshot: an RFC 3339 time, a duration\n" +
			"from now (e.g. 720h), or \"never\". Needs drive:snapshot-admin.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			at, err := parseSnapshotExpiry(args[1], time.Now())
			if err != nil {
				return err
			}
			s, err := rt.client().SetDriveSnapshotExpiry(cmd.Context(), args[0], at)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(s)
			}
			fmt.Printf("Snapshot %s expires: %s\n", s.Name, formatSnapshotExpiry(s.ExpiresAt))
			return nil
		},
	}
}

func newDriveSnapshotDeleteCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete a drive snapshot (snapshot admins)",
		Long: "Delete a snapshot's data. Its record stays for 90 days (list it with\n" +
			"\"nexus drive snapshot list --deleted\"). Needs drive:snapshot-admin.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rt.client().DeleteDriveSnapshot(cmd.Context(), args[0]); err != nil {
				return err
			}
			fmt.Println("Deleted")
			return nil
		},
	}
}

// newDriveScheduleCmd is "nexus drive schedule": snapshot schedules.
func newDriveScheduleCmd(rt *Runtime) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "schedule",
		Short: "Manage drive snapshot schedules",
		Long: "A schedule snapshots the drives its selector covers (one drive, drives\n" +
			"with an owner and/or tags, or every drive) at fixed UTC times: runs fall\n" +
			"on multiples of the interval since the Unix epoch, plus the offset. Its\n" +
			"retention keeps each drive's newest --keep snapshots it took, and with\n" +
			"--max-age also expires older ones (always keeping the newest). Anyone who\n" +
			"may read a drive may list schedules; changing them needs\n" +
			"drive:snapshot-admin covering every drive the selector names.",
	}
	cmd.AddCommand(
		newDriveScheduleListCmd(rt),
		newDriveScheduleGetCmd(rt),
		newDriveScheduleCreateCmd(rt),
		newDriveScheduleUpdateCmd(rt),
		newDriveScheduleEnableCmd(rt, "pause", false),
		newDriveScheduleEnableCmd(rt, "resume", true),
		newDriveScheduleDeleteCmd(rt),
	)
	return cmd
}

// scheduleSelector describes a schedule's selector for display.
func scheduleSelector(sc client.DriveSnapshotSchedule) string {
	switch {
	case sc.All:
		return "all drives"
	case sc.DriveID != "":
		return "drive " + sc.DriveID
	}
	var parts []string
	if sc.Owner != "" {
		parts = append(parts, "owner "+sc.Owner)
	}
	if len(sc.Tags) > 0 {
		parts = append(parts, "tags "+strings.Join(sc.Tags, ","))
	}
	return strings.Join(parts, " or ")
}

// scheduleRetention describes a schedule's retention for display.
func scheduleRetention(sc client.DriveSnapshotSchedule) string {
	r := fmt.Sprintf("keep %d", sc.Keep)
	if sc.MaxAge != "" {
		r += ", max age " + sc.MaxAge
	}
	return r
}

// formatSnapshotSpace renders a snapshot space setting; 0 is the drive's size.
func formatSnapshotSpace(b uint64) string {
	if b == 0 {
		return "drive size"
	}
	return formatBytes(b)
}

func newDriveScheduleListCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List snapshot schedules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			scheds, err := rt.client().ListDriveSnapshotSchedules(cmd.Context())
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(scheds)
			}
			w := newTabWriter()
			fmt.Fprintln(w, "NAME\tSELECTOR\tINTERVAL\tOFFSET\tRETENTION\tSPACE\tSTATE\tNEXT RUN\tLAST ERROR")
			for _, sc := range scheds {
				state := "enabled"
				if !sc.Enabled {
					state = "paused"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", sc.Name, scheduleSelector(sc), sc.Interval, sc.Offset,
					scheduleRetention(sc), formatSnapshotSpace(sc.SnapshotSpaceBytes), state, formatSnapshotTime(sc.NextRunAt), sc.LastError)
			}
			flushTabWriter(w)
			return nil
		},
	}
}

func newDriveScheduleGetCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "get <schedule>",
		Short: "Get a snapshot schedule (name or ID)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, err := rt.client().GetDriveSnapshotSchedule(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(sc)
			}
			printSchedule(*sc)
			return nil
		},
	}
}

func printSchedule(sc client.DriveSnapshotSchedule) {
	w := newTabWriter()
	fmt.Fprintf(w, "ID:\t%s\nName:\t%s\nSelector:\t%s\n", sc.ID, sc.Name, scheduleSelector(sc))
	fmt.Fprintf(w, "Interval:\t%s\nOffset:\t%s\nRetention:\t%s\n", sc.Interval, sc.Offset, scheduleRetention(sc))
	fmt.Fprintf(w, "Snapshot Space:\t%s\nEnabled:\t%t\n", formatSnapshotSpace(sc.SnapshotSpaceBytes), sc.Enabled)
	fmt.Fprintf(w, "Next Run:\t%s\nLast Run:\t%s\n", formatSnapshotTime(sc.NextRunAt), formatSnapshotTime(sc.LastRunAt))
	if sc.LastError != "" {
		fmt.Fprintf(w, "Last Error:\t%s\n", sc.LastError)
	}
	fmt.Fprintf(w, "Created:\t%s by %s\n", formatSnapshotTime(&sc.CreatedAt), sc.CreatedBy)
	flushTabWriter(w)
}

// scheduleFlags binds the flags shared by schedule create and update. Only
// flags the user set end up in the params.
type scheduleFlags struct {
	drive, owner, interval, offset, maxAge, space string
	tags                                          []string
	all                                           bool
	keep                                          int
}

func (f *scheduleFlags) bind(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.StringVar(&f.drive, "drive", "", "Selector: one drive (name or ID)")
	fl.StringVar(&f.owner, "owner", "", "Selector: drives with this owner")
	fl.StringArrayVar(&f.tags, "tag", nil, "Selector: drives carrying this tag (repeatable; matches any)")
	fl.BoolVar(&f.all, "all", false, "Selector: every drive (needs an unscoped drive:snapshot-admin rule)")
	fl.StringVar(&f.interval, "interval", "", "Time between runs, at least 15m (e.g. 24h)")
	fl.StringVar(&f.offset, "offset", "", "Offset from multiples of the interval since the Unix epoch, UTC (e.g. 3h with --interval 24h: daily at 03:00 UTC)")
	fl.IntVar(&f.keep, "keep", 0, "How many of its newest snapshots each drive keeps (1-1000)")
	fl.StringVar(&f.maxAge, "max-age", "", "Also expire its snapshots older than this, keeping each drive's newest (0: no limit)")
	fl.StringVar(&f.space, "snapshot-space", "", "Snapshot space for each drive it covers (e.g. 10Gi; 0: the drive's size)")
}

// parseSnapshotSpace reads a size such as 10Gi or 20G; "0" is the drive's size.
func parseSnapshotSpace(s string) (uint64, error) {
	if strings.TrimSpace(s) == "0" {
		return 0, nil
	}
	b, err := bytesize.Parse(s)
	if err != nil {
		return 0, fmt.Errorf("snapshot space %q: want a size such as 10Gi or 20G, or 0 for the drive's size", s)
	}
	return b, nil
}

func (f *scheduleFlags) params(cmd *cobra.Command) (client.DriveSnapshotScheduleParams, error) {
	var p client.DriveSnapshotScheduleParams
	fl := cmd.Flags()
	str := func(name, v string) *string {
		if fl.Changed(name) {
			return &v
		}
		return nil
	}
	p.Drive, p.Owner = str("drive", f.drive), str("owner", f.owner)
	if fl.Changed("tag") {
		p.Tags = &f.tags
	}
	if fl.Changed("all") {
		p.All = &f.all
	}
	p.Interval, p.Offset, p.MaxAge = str("interval", f.interval), str("offset", f.offset), str("max-age", f.maxAge)
	if fl.Changed("keep") {
		p.Keep = &f.keep
	}
	if fl.Changed("snapshot-space") {
		b, err := parseSnapshotSpace(f.space)
		if err != nil {
			return p, err
		}
		p.SnapshotSpaceBytes = &b
	}
	return p, nil
}

func newDriveScheduleCreateCmd(rt *Runtime) *cobra.Command {
	var f scheduleFlags
	var paused bool
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a snapshot schedule (snapshot admins)",
		Example: "  nexus drive schedule create agent-state --tag agent-state --interval 1h --keep 48 --max-age 168h\n" +
			"  nexus drive schedule create nightly --owner agent-a --interval 24h --offset 3h --keep 14 --snapshot-space 20Gi",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := f.params(cmd)
			if err != nil {
				return err
			}
			p.Name = &args[0]
			if paused {
				enabled := false
				p.Enabled = &enabled
			}
			sc, err := rt.client().CreateDriveSnapshotSchedule(cmd.Context(), p)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(sc)
			}
			fmt.Printf("Created schedule %s (%s)\n", sc.Name, sc.ID)
			return nil
		},
	}
	f.bind(cmd)
	cmd.Flags().BoolVar(&paused, "paused", false, "Create it paused")
	_ = cmd.MarkFlagRequired("interval")
	_ = cmd.MarkFlagRequired("keep")
	cmd.MarkFlagsMutuallyExclusive("drive", "all")
	cmd.MarkFlagsMutuallyExclusive("owner", "all")
	cmd.MarkFlagsMutuallyExclusive("tag", "all")
	return cmd
}

func newDriveScheduleUpdateCmd(rt *Runtime) *cobra.Command {
	var f scheduleFlags
	var name string
	cmd := &cobra.Command{
		Use:   "update <schedule>",
		Short: "Change a snapshot schedule (snapshot admins)",
		Long: "Change the given settings of a schedule (name or ID). Any selector flag\n" +
			"(--drive, --owner, --tag, --all) replaces the whole selector.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := f.params(cmd)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("name") {
				p.Name = &name
			}
			sc, err := rt.client().UpdateDriveSnapshotSchedule(cmd.Context(), args[0], p)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(sc)
			}
			fmt.Printf("Updated schedule %s\n", sc.Name)
			return nil
		},
	}
	f.bind(cmd)
	cmd.Flags().StringVar(&name, "name", "", "Rename the schedule")
	cmd.MarkFlagsMutuallyExclusive("drive", "all")
	cmd.MarkFlagsMutuallyExclusive("owner", "all")
	cmd.MarkFlagsMutuallyExclusive("tag", "all")
	return cmd
}

func newDriveScheduleEnableCmd(rt *Runtime, verb string, enabled bool) *cobra.Command {
	short := "Pause a snapshot schedule (snapshot admins)"
	if enabled {
		short = "Resume a paused snapshot schedule (snapshot admins)"
	}
	return &cobra.Command{
		Use:   verb + " <schedule>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sc, err := rt.client().UpdateDriveSnapshotSchedule(cmd.Context(), args[0], client.DriveSnapshotScheduleParams{Enabled: &enabled})
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(sc)
			}
			if enabled {
				fmt.Printf("Resumed schedule %s; next run %s\n", sc.Name, formatSnapshotTime(sc.NextRunAt))
			} else {
				fmt.Printf("Paused schedule %s\n", sc.Name)
			}
			return nil
		},
	}
}

func newDriveScheduleDeleteCmd(rt *Runtime) *cobra.Command {
	var deleteSnapshots bool
	cmd := &cobra.Command{
		Use:   "delete <schedule>",
		Short: "Delete a snapshot schedule (snapshot admins)",
		Long: "Delete a schedule. Its snapshots are kept as manual snapshots, which\n" +
			"never expire, unless --delete-snapshots deletes them too.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rt.client().DeleteDriveSnapshotSchedule(cmd.Context(), args[0], deleteSnapshots); err != nil {
				return err
			}
			if deleteSnapshots {
				fmt.Println("Deleted the schedule and its snapshots")
			} else {
				fmt.Println("Deleted the schedule; its snapshots are kept as manual snapshots")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&deleteSnapshots, "delete-snapshots", false, "Delete the schedule's snapshots too")
	return cmd
}

func newDriveSnapshotSpaceCmd(rt *Runtime) *cobra.Command {
	return &cobra.Command{
		Use:   "snapshot-space <drive> <size>",
		Short: "Set how much a drive's snapshots may hold (snapshot admins)",
		Long: "Set the drive's own snapshot space: the drive and all of its snapshots may\n" +
			"hold its size plus this much (e.g. 10Gi; 0 means the drive's size).\n" +
			"Schedules that match the drive take precedence. When the space is full,\n" +
			"writes to the drive fail; no snapshot is deleted to make room. The space\n" +
			"counts against the owner's storage quota. Needs drive:snapshot-admin.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := parseSnapshotSpace(args[1])
			if err != nil {
				return err
			}
			d, err := rt.client().SetDriveSnapshotSpace(cmd.Context(), args[0], b)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(d)
			}
			fmt.Printf("Drive %s: own snapshot space set to %s\n", d.Name, formatSnapshotSpace(b))
			return nil
		},
	}
}

// remainingSnapshotsNote says how many of a deleted drive's snapshots remain
// and until when, or "" when none do.
func remainingSnapshotsNote(ctx context.Context, c *client.Client, driveID string) string {
	snaps, err := c.ListDriveSnapshots(ctx, driveID, false)
	if err != nil || len(snaps) == 0 {
		return ""
	}
	var last *time.Time
	forever := false
	for _, s := range snaps {
		if s.ExpiresAt == nil {
			forever = true
			break
		}
		if last == nil || s.ExpiresAt.After(*last) {
			last = s.ExpiresAt
		}
	}
	until := "until an admin deletes them"
	if !forever {
		until = "until " + formatSnapshotTime(last)
	}
	noun := "snapshots remain"
	if len(snaps) == 1 {
		noun = "snapshot remains"
		if forever {
			until = "until an admin deletes it"
		}
	}
	return fmt.Sprintf("%d %s, kept %s (nexus drive snapshot list %s)", len(snaps), noun, until, driveID)
}

func snapshotDriveColumn(s client.DriveSnapshot) string {
	if s.DriveDeleted {
		return s.DriveName + " (deleted)"
	}
	return s.DriveName
}

func formatSnapshotTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func formatSnapshotExpiry(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return formatSnapshotTime(t)
}
