package backup

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"proxy-guard/internal/config"
	"proxy-guard/internal/store"

	"filippo.io/age"
)

// Create builds a consistent SQLite snapshot + config.yaml tar.gz.age encrypted backup.
func Create(cfgPath string, cfg *config.Config, st *store.Store, outPath string) (string, error) {
	recipientStr := strings.TrimSpace(cfg.Backup.AgeRecipient)
	if recipientStr == "" {
		return "", fmt.Errorf("未配置 backup.age_recipient（请先用 age-keygen 生成公钥并填入 config.yaml）")
	}
	recipient, err := age.ParseX25519Recipient(recipientStr)
	if err != nil {
		return "", fmt.Errorf("解析 age 公钥失败: %w", err)
	}

	if outPath == "" {
		if err := os.MkdirAll(cfg.Backup.Dir, 0o700); err != nil {
			return "", err
		}
		outPath = filepath.Join(cfg.Backup.Dir, fmt.Sprintf("proxy-guard-%s.tar.gz.age", time.Now().Format("20060102-150405")))
	} else {
		if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
			return "", err
		}
	}

	tmpDir, err := os.MkdirTemp("", "pg-backup-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	dbSnap := filepath.Join(tmpDir, "pg.db")
	if err := st.DB.Exec("VACUUM INTO ?", dbSnap).Error; err != nil {
		return "", fmt.Errorf("生成 SQLite 快照失败: %w", err)
	}

	outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer outFile.Close()

	ageW, err := age.Encrypt(outFile, recipient)
	if err != nil {
		return "", err
	}
	gzW := gzip.NewWriter(ageW)
	tarW := tar.NewWriter(gzW)

	if err := addFileToTar(tarW, dbSnap, "pg.db"); err != nil {
		return "", err
	}
	if cfgPath != "" {
		if _, err := os.Stat(cfgPath); err == nil {
			if err := addFileToTar(tarW, cfgPath, "config.yaml"); err != nil {
				return "", err
			}
		}
	}

	if err := tarW.Close(); err != nil {
		return "", err
	}
	if err := gzW.Close(); err != nil {
		return "", err
	}
	if err := ageW.Close(); err != nil {
		return "", err
	}
	return outPath, nil
}

func addFileToTar(tw *tar.Writer, srcPath, name string) error {
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	hdr := &tar.Header{
		Name:    name,
		Mode:    0o600,
		Size:    info.Size(),
		ModTime: info.ModTime(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}
