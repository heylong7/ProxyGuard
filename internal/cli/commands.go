package cli

import (
	"errors"
	"fmt"
	"strings"

	"proxy-guard/internal/api"
	"proxy-guard/internal/buildinfo"
	"proxy-guard/internal/config"

	"github.com/charmbracelet/huh"
	"github.com/spf13/cobra"
)

type ServeFunc func(cfgPath string) error

func NewRootCmd(serveFn ServeFunc) *cobra.Command {
	var cfgPath string

	getClient := func() *api.Client {
		sock := config.DefaultSocketPath
		if cfg, err := config.Load(cfgPath); err == nil && cfg.SocketPath != "" {
			sock = cfg.SocketPath
		}
		return api.NewClient(sock)
	}

	root := &cobra.Command{
		Use:     "pg",
		Short:   "ProxyGuard 轻量拼车代理管理工具",
		Version: fmt.Sprintf("%s (%s)", buildinfo.Version, buildinfo.Commit),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runMainMenu(cfgPath, getClient())
		},
	}
	root.PersistentFlags().StringVarP(&cfgPath, "config", "c", config.DefaultConfigPath, "配置文件路径")

	// 1. init
	root.AddCommand(&cobra.Command{
		Use:   "init",
		Short: "初始化生成 config.yaml（支持一键导入 233boy / 旧版配置）",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runInitWizard(cfgPath)
		},
	})

	// 2. serve
	root.AddCommand(&cobra.Command{
		Use:   "serve",
		Short: "启动后台代理与监控服务（由 systemd 运行）",
		RunE: func(cmd *cobra.Command, args []string) error {
			return serveFn(cfgPath)
		},
	})

	// 3. status
	root.AddCommand(&cobra.Command{
		Use:   "status [user]",
		Short: "查看机器负载、本月总流量与用户列表",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			user := ""
			if len(args) == 1 {
				user = args[0]
			}
			return printStatus(getClient(), user)
		},
	})

	// 4. add
	var addTraffic, addExpire, addUUID string
	var addSpeed, addResetDay int
	addCmd := &cobra.Command{
		Use:   "add [user]",
		Short: "添加新用户并输出分享链接",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := getClient()
			if len(args) == 0 {
				if err := menuAddUser(client); err != nil && !errors.Is(err, huh.ErrUserAborted) {
					return err
				}
				return nil
			}
			limitBytes, err := config.ParseBytes(addTraffic)
			if err != nil {
				return err
			}
			resp, err := client.AddUser(api.AddUserRequest{
				Name:              args[0],
				UUID:              addUUID,
				TrafficLimitBytes: limitBytes,
				SpeedLimitMbps:    addSpeed,
				ExpireSpec:        addExpire,
				ResetDay:          addResetDay,
			})
			if err != nil {
				return err
			}
			fmt.Printf("已添加用户 %s\n", resp.User.Name)
			printShareLinks(resp.Links, resp.SubURL, false)
			return nil
		},
	}
	addCmd.Flags().StringVar(&addTraffic, "traffic", "0", "月流量上限（如 100G / 500G / 0）")
	addCmd.Flags().IntVar(&addSpeed, "speed", 0, "单用户限速 Mbps（0 不限）")
	addCmd.Flags().StringVar(&addExpire, "expire", "never", "有效期（如 30d / 2027-01-01 / never）")
	addCmd.Flags().IntVar(&addResetDay, "reset-day", 0, "每月流量重置日（1-31，0 沿用全局）")
	addCmd.Flags().StringVar(&addUUID, "uuid", "", "自定义 UUID（可选，方便老用户迁移）")
	root.AddCommand(addCmd)

	// 5. set
	var setTraffic, setExpire string
	var setSpeed, setResetDay int
	var setEnable, setDisable, setResetTraffic bool
	setCmd := &cobra.Command{
		Use:   "set [user]",
		Short: "修改用户流量上限、限速、有效期或启停状态（即时生效）",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := getClient()
			name := ""
			if len(args) == 1 {
				name = args[0]
			} else {
				var err error
				name, err = pickUser(client, "选择要修改的用户")
				if err != nil {
					if errors.Is(err, huh.ErrUserAborted) {
						return nil
					}
					return err
				}
				if name == "" {
					return nil
				}
			}
			anyFlag := cmd.Flags().Changed("traffic") || cmd.Flags().Changed("speed") ||
				cmd.Flags().Changed("expire") || cmd.Flags().Changed("reset-day") || setEnable || setDisable || setResetTraffic
			if !anyFlag {
				if err := menuEditUser(client, name); err != nil && !errors.Is(err, huh.ErrUserAborted) {
					return err
				}
				return nil
			}
			var req api.UpdateUserRequest
			if cmd.Flags().Changed("traffic") {
				b, err := config.ParseBytes(setTraffic)
				if err != nil {
					return err
				}
				req.TrafficLimitBytes = &b
			}
			if cmd.Flags().Changed("speed") {
				req.SpeedLimitMbps = &setSpeed
			}
			if cmd.Flags().Changed("expire") {
				req.ExpireSpec = &setExpire
			}
			if cmd.Flags().Changed("reset-day") {
				req.ResetDay = &setResetDay
			}
			if setEnable {
				t := true
				req.Enabled = &t
			} else if setDisable {
				f := false
				req.Enabled = &f
			}
			req.ResetTraffic = setResetTraffic

			u, err := client.UpdateUser(name, req)
			if err != nil {
				return err
			}
			fmt.Printf("已更新 %s（状态: %s，限速: %s，流量上限: %s）\n",
				u.Name, u.Status, formatSpeed(u.SpeedLimitMbps), formatLimit(u.TrafficLimitBytes))
			return nil
		},
	}
	setCmd.Flags().StringVar(&setTraffic, "traffic", "", "新月流量上限（如 200G / 0）")
	setCmd.Flags().IntVar(&setSpeed, "speed", 0, "新限速 Mbps（0 不限）")
	setCmd.Flags().StringVar(&setExpire, "expire", "", "续期或改到期（+30d / 2027-06-01 / never）")
	setCmd.Flags().IntVar(&setResetDay, "reset-day", 0, "每月流量重置日（1-31，0 沿用全局）")
	setCmd.Flags().BoolVar(&setEnable, "enable", false, "启用该用户")
	setCmd.Flags().BoolVar(&setDisable, "disable", false, "禁用该用户并立即断流")
	setCmd.Flags().BoolVar(&setResetTraffic, "reset-traffic", false, "清零本周期已用流量")
	root.AddCommand(setCmd)

	// 6. del
	root.AddCommand(&cobra.Command{
		Use:   "del [user]",
		Short: "删除用户",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := getClient()
			name := ""
			interactive := len(args) == 0
			if interactive {
				var err error
				name, err = pickUser(client, "选择要删除的用户")
				if err != nil {
					if errors.Is(err, huh.ErrUserAborted) {
						return nil
					}
					return err
				}
				if name == "" {
					return nil
				}
				var ok bool
				if err := huh.NewConfirm().Title(fmt.Sprintf("确认删除用户 %s？", name)).Value(&ok).Run(); err != nil {
					if errors.Is(err, huh.ErrUserAborted) {
						return nil
					}
					return err
				}
				if !ok {
					return nil
				}
			} else {
				name = args[0]
			}
			if err := client.DeleteUser(name); err != nil {
				return err
			}
			fmt.Printf("已删除用户 %s\n", name)
			return nil
		},
	})

	// 7. url
	var showQR bool
	urlCmd := &cobra.Command{
		Use:   "url [user]",
		Short: "查看用户分享链接（支持 --qr 打印二维码）",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := getClient()
			name := ""
			if len(args) == 1 {
				name = args[0]
			} else {
				var err error
				name, err = pickUser(client, "选择要查看链接的用户")
				if err != nil {
					if errors.Is(err, huh.ErrUserAborted) {
						return nil
					}
					return err
				}
				if name == "" {
					return nil
				}
			}
			d, err := client.GetUser(name)
			if err != nil {
				return err
			}
			printShareLinks(d.Links, d.SubURL, showQR)
			return nil
		},
	}
	urlCmd.Flags().BoolVar(&showQR, "qr", false, "同时在终端输出二维码")
	root.AddCommand(urlCmd)

	// 8. block
	root.AddCommand(&cobra.Command{
		Use:   "block [add|del|list] [domain]",
		Short: "管理黑名单域名（如 ping0.cc / ipqualityscore.com）",
		Args:  cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			client := getClient()
			if len(args) == 0 || args[0] == "list" {
				list, err := client.ListBlocked()
				if err != nil {
					return err
				}
				if len(list) == 0 {
					fmt.Println("当前没有自定义黑名单域名。")
					return nil
				}
				fmt.Println(strings.Join(list, "\n"))
				return nil
			}
			if len(args) < 2 {
				return fmt.Errorf("用法: pg block %s <domain>", args[0])
			}
			switch args[0] {
			case "add":
				list, err := client.AddBlocked(args[1])
				if err != nil {
					return err
				}
				fmt.Printf("已添加黑名单 %s（当前共 %d 条）\n", args[1], len(list))
			case "del":
				list, err := client.DelBlocked(args[1])
				if err != nil {
					return err
				}
				fmt.Printf("已移除黑名单 %s（当前共 %d 条）\n", args[1], len(list))
			default:
				return fmt.Errorf("未知操作 %q（支持 add / del / list）", args[0])
			}
			return nil
		},
	})

	// 9. backup
	var backupOut string
	backupCmd := &cobra.Command{
		Use:   "backup",
		Short: "生成 age 加密备份包（SQLite + config.yaml）",
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := getClient().Backup(backupOut)
			if err != nil {
				return err
			}
			fmt.Printf("加密备份已生成: %s\n", p)
			return nil
		},
	}
	backupCmd.Flags().StringVar(&backupOut, "out", "", "自定义备份输出路径")
	root.AddCommand(backupCmd)

	return root
}
