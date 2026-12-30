// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/client"
)

func newDriveCreateCmd(rt *Runtime) *cobra.Command {
	var params client.CreateDriveParams
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a drive",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params.Name = args[0]
			d, err := rt.client().CreateDrive(cmd.Context(), params)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(d)
			}
			fmt.Printf("Created drive %s (%s)\n", d.Name, d.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&params.Size, "size", "", "Drive size (e.g. 1G, 500M)")
	cmd.Flags().StringVar(&params.MountPath, "mount-path", "", "Mount path inside VM")
	cmd.Flags().StringArrayVar(&params.Tags, "tag", nil, "Drive tag (repeatable); with the owner, tags decide which vm_scope covers the drive")
	_ = cmd.MarkFlagRequired("size")
	_ = cmd.MarkFlagRequired("mount-path")
	return cmd
}

func newDriveAttachCmd(rt *Runtime) *cobra.Command {
	var vmRef string
	var opts client.AttachDriveOptions
	cmd := &cobra.Command{
		Use:   "attach <id>",
		Short: "Attach a drive to a VM",
		Long: "Attach a drive to a stopped VM. A drive may be attached read-only to\n" +
			"any number of VMs plus writable to at most one.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rt.client().AttachDriveWithOptions(cmd.Context(), args[0], vmRef, opts); err != nil {
				return err
			}
			fmt.Println("Attached")
			return nil
		},
	}
	cmd.Flags().StringVar(&vmRef, "vm", "", "VM ID or name")
	cmd.Flags().BoolVar(&opts.ReadOnly, "read-only", false, "Mount the drive read-only in this VM (a drive takes any number of read-only attachments)")
	_ = cmd.MarkFlagRequired("vm")
	return cmd
}

func newDriveCloneCmd(rt *Runtime) *cobra.Command {
	var params client.CloneDriveParams
	cmd := &cobra.Command{
		Use:   "clone <source> <name>",
		Short: "Clone a drive (copy-on-write)",
		Long: "Clone a drive (copy-on-write). The source may be detached, attached\n" +
			"read-only, or attached to a stopped VM. A drive attached read-write to a\n" +
			"running VM needs --allow-live, and the clone is then only crash-consistent:\n" +
			"unwritten guest data is missing and files may be partial. For seed or secrets\n" +
			"drives, attach them with --read-only, or keep a detached \"-seed\" drive.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			params.SourceVolumeRef, params.Name = args[0], args[1]
			d, err := rt.client().CloneDrive(cmd.Context(), params)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(d)
			}
			fmt.Printf("Cloned drive %s (%s)\n", d.Name, d.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&params.MountPath, "mount-path", "", "Mount path inside VM (default: the source's)")
	cmd.Flags().StringVar(&params.SnapshotName, "snapshot-name", "", "Keep the intermediate snapshot under this name")
	cmd.Flags().BoolVar(&params.AllowLive, "allow-live", false,
		"Clone a drive attached read-write to a running VM (crash-consistent only)")
	cmd.Flags().BoolVar(&params.AllowFullCopy, "allow-full-copy", false,
		"Copy all of the source's data when it has snapshots, instead of failing")
	cmd.Flags().StringArrayVar(&params.Tags, "tag", nil, "Tag for the new drive (repeatable); the source's tags are not copied")
	return cmd
}

func newDriveSetOwnerCmd(rt *Runtime) *cobra.Command {
	var tags []string
	cmd := &cobra.Command{
		Use:   "set-owner <drive> <owner>",
		Short: "Assign a drive's owner and tags (operators only)",
		Long: "Assign a drive's owner and replace its tags. The owner and tags decide\n" +
			"which vm_scope covers the drive. Drives without an owner are refused to\n" +
			"everyone but operators until one is assigned. Only an operator may run\n" +
			"this: a rule granting \"*\" or node:admin, or the local host.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := rt.client().SetDriveOwner(cmd.Context(), args[0], args[1], tags)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(d)
			}
			fmt.Printf("Drive %s is owned by %s\n", d.Name, d.Owner)
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&tags, "tag", nil, "Drive tag (repeatable); replaces the current tags")
	return cmd
}

func newDeviceCreateCmd(rt *Runtime) *cobra.Command {
	var params client.CreateDeviceParams
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a device mapping",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params.Name = args[0]
			d, err := rt.client().CreateDevice(cmd.Context(), params)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(d)
			}
			fmt.Printf("Created device %s (%s)\n", d.Name, d.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&params.HostPath, "host-path", "", "Path on the host")
	cmd.Flags().StringVar(&params.ContainerPath, "container-path", "", "Path inside the VM container")
	cmd.Flags().StringVar(&params.Permissions, "permissions", "", "Device permissions (e.g. rwm)")
	cmd.Flags().Uint32Var(&params.GID, "gid", 0, "Group ID for the device")
	cmd.Flags().BoolVar(&params.Shared, "shared", false, "Let several VMs hold the mapping at once (e.g. GPU render nodes, RDMA uverbs); the class is derived from the host device")
	_ = cmd.MarkFlagRequired("host-path")
	_ = cmd.MarkFlagRequired("container-path")
	_ = cmd.MarkFlagRequired("permissions")
	return cmd
}

func newDeviceAttachCmd(rt *Runtime) *cobra.Command {
	var vmRef string
	cmd := &cobra.Command{
		Use:   "attach <id>",
		Short: "Attach a device to a VM",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rt.client().AttachDevice(cmd.Context(), args[0], vmRef); err != nil {
				return err
			}
			fmt.Println("Attached")
			return nil
		},
	}
	cmd.Flags().StringVar(&vmRef, "vm", "", "VM ID or name")
	_ = cmd.MarkFlagRequired("vm")
	return cmd
}

func newTemplateCreateCmd(rt *Runtime) *cobra.Command {
	var params client.CreateTemplateParams
	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a template",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			params.Name = args[0]
			t, err := rt.client().CreateTemplate(cmd.Context(), params)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(t)
			}
			fmt.Printf("Created template %s (%s)\n", t.Name, t.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&params.Distro, "distro", "", "Target distro (matches /etc/os-release ID)")
	cmd.Flags().StringVar(&params.Script, "script", "", "Provisioning script content")
	_ = cmd.MarkFlagRequired("distro")
	_ = cmd.MarkFlagRequired("script")
	return cmd
}

func newTemplateUpdateCmd(rt *Runtime) *cobra.Command {
	var params client.UpdateTemplateParams
	cmd := &cobra.Command{
		Use:   "update <id>",
		Short: "Update a template",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			t, err := rt.client().UpdateTemplate(cmd.Context(), args[0], params)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(t)
			}
			fmt.Printf("Updated template %s (%s)\n", t.Name, t.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&params.Name, "name", "", "Template name")
	cmd.Flags().StringVar(&params.Distro, "distro", "", "Target distro")
	cmd.Flags().StringVar(&params.Script, "script", "", "Provisioning script content")
	return cmd
}

func newVMExportCmd(rt *Runtime) *cobra.Command {
	var (
		includeDevices bool
		outputFile     string
	)
	cmd := &cobra.Command{
		Use:   "export <id>",
		Short: "Export a VM to a backup archive",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := os.Create(outputFile)
			if err != nil {
				return fmt.Errorf("create output file: %w", err)
			}
			defer f.Close()
			if err := rt.longClient().ExportVM(cmd.Context(), args[0], includeDevices, f); err != nil {
				_ = os.Remove(outputFile)
				return err
			}
			fmt.Printf("Exported VM %s to %s\n", args[0], outputFile)
			return nil
		},
	}
	cmd.Flags().BoolVar(&includeDevices, "include-devices", false, "Include device mappings in export")
	cmd.Flags().StringVarP(&outputFile, "output", "o", "", "Output file path")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}

func newVMImportCmd(rt *Runtime) *cobra.Command {
	var strictDevices bool
	cmd := &cobra.Command{
		Use:   "import <file>",
		Short: "Import a VM from a backup archive",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := os.Open(args[0])
			if err != nil {
				return fmt.Errorf("open archive: %w", err)
			}
			defer f.Close()
			result, err := rt.longClient().ImportVM(cmd.Context(), f, strictDevices)
			if err != nil {
				return err
			}
			if rt.JSON {
				return rt.printJSON(result)
			}
			fmt.Printf("Imported VM %s (%s)\n", result.VM.Name, result.VM.ID)
			for _, w := range result.Warnings {
				fmt.Printf("Warning: %s\n", w)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&strictDevices, "strict-devices", false, "Fail if device mappings cannot be restored")
	return cmd
}
