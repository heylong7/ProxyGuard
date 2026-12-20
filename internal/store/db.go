package store

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type User struct {
	ID                uint      `gorm:"primaryKey" json:"id"`
	Name              string    `gorm:"uniqueIndex;not null" json:"name"`
	UUID              string    `gorm:"uniqueIndex;not null" json:"uuid"`
	SSKey             string    `gorm:"not null" json:"ss_key"`
	Enabled           bool      `gorm:"not null;default:true" json:"enabled"`
	TrafficLimitBytes int64     `gorm:"not null;default:0" json:"traffic_limit_bytes"`
	UsedBytes         int64     `gorm:"not null;default:0" json:"used_bytes"`
	SpeedLimitMbps    int       `gorm:"not null;default:0" json:"speed_limit_mbps"`
	ExpireAt           int64     `gorm:"not null;default:0" json:"expire_at"`
	ExpireWarnedFor    int64     `gorm:"not null;default:0" json:"-"`
	ExpiredNotifiedFor int64     `gorm:"not null;default:0" json:"-"`
	ResetDay           int       `gorm:"not null;default:0" json:"reset_day"`
	LastResetCycle    string    `gorm:"not null;default:''" json:"last_reset_cycle"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

func (u User) IsActive(now int64) bool {
	if !u.Enabled {
		return false
	}
	if u.ExpireAt > 0 && now >= u.ExpireAt {
		return false
	}
	if u.TrafficLimitBytes > 0 && u.UsedBytes >= u.TrafficLimitBytes {
		return false
	}
	return true
}

func (u User) StatusText(now int64) string {
	if !u.Enabled {
		return "已禁用"
	}
	if u.ExpireAt > 0 && now >= u.ExpireAt {
		return "已到期"
	}
	if u.TrafficLimitBytes > 0 && u.UsedBytes >= u.TrafficLimitBytes {
		return "已超流量"
	}
	return "正常"
}

type HostState struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	CycleKey     string    `gorm:"not null;default:''" json:"cycle_key"`
	CycleRxBytes int64     `gorm:"not null;default:0" json:"cycle_rx_bytes"`
	CycleTxBytes int64     `gorm:"not null;default:0" json:"cycle_tx_bytes"`
	LastNetRx    uint64    `gorm:"not null;default:0" json:"last_net_rx"`
	LastNetTx    uint64    `gorm:"not null;default:0" json:"last_net_tx"`
	Warn85Sent   bool      `gorm:"not null;default:false" json:"warn_85_sent"`
	Warn95Sent   bool      `gorm:"not null;default:false" json:"warn_95_sent"`
	Stopped95    bool      `gorm:"not null;default:false" json:"stopped_95"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type AuditMinute struct {
	ID          uint   `gorm:"primaryKey" json:"id"`
	MinuteTS    int64  `gorm:"index;not null" json:"minute_ts"`
	User        string `gorm:"index;not null" json:"user"`
	Domain      string `gorm:"not null" json:"domain"`
	SourceIP    string `gorm:"not null" json:"source_ip"`
	Conns       int64  `gorm:"not null" json:"conns"`
	Bytes       int64  `gorm:"not null" json:"bytes"`
	BlockedRule string `gorm:"not null;default:''" json:"blocked_rule"`
}

type Alert struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	User      string    `gorm:"index;not null" json:"user"`
	AlertType string    `gorm:"not null" json:"alert_type"`
	Summary   string    `gorm:"not null" json:"summary"`
	CreatedAt time.Time `gorm:"index" json:"created_at"`
}

type Store struct {
	DB *gorm.DB
}

func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
			return nil, err
		}
	}
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	if err := db.AutoMigrate(&User{}, &HostState{}, &AuditMinute{}, &Alert{}); err != nil {
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}
	return &Store{DB: db}, nil
}

func (s *Store) Close() error {
	sqlDB, err := s.DB.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

func (s *Store) ListUsers() ([]User, error) {
	var users []User
	err := s.DB.Order("id asc").Find(&users).Error
	return users, err
}

func (s *Store) GetUser(name string) (*User, error) {
	var u User
	if err := s.DB.Where("name = ?", name).First(&u).Error; err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) GetUserByUUID(uid string) (*User, error) {
	var u User
	if err := s.DB.Where("uuid = ?", uid).First(&u).Error; err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) CreateUser(u *User) error {
	return s.DB.Create(u).Error
}

func (s *Store) SaveUser(u *User) error {
	return s.DB.Save(u).Error
}

func (s *Store) DeleteUser(name string) error {
	res := s.DB.Where("name = ?", name).Delete(&User{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func (s *Store) AddUserBytes(deltas map[string]int64) error {
	if len(deltas) == 0 {
		return nil
	}
	return s.DB.Transaction(func(tx *gorm.DB) error {
		for name, delta := range deltas {
			if delta <= 0 {
				continue
			}
			if err := tx.Model(&User{}).Where("name = ?", name).
				UpdateColumn("used_bytes", gorm.Expr("used_bytes + ?", delta)).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) GetHostState() (*HostState, error) {
	var hs HostState
	err := s.DB.First(&hs, 1).Error
	if err == gorm.ErrRecordNotFound {
		hs = HostState{ID: 1}
		if err := s.DB.Create(&hs).Error; err != nil {
			return nil, err
		}
		return &hs, nil
	}
	return &hs, err
}

func (s *Store) SaveHostState(hs *HostState) error {
	hs.ID = 1
	return s.DB.Save(hs).Error
}

func (s *Store) InsertAuditRows(rows []AuditMinute) error {
	if len(rows) == 0 {
		return nil
	}
	return s.DB.CreateInBatches(rows, 100).Error
}

func (s *Store) InsertAlert(a *Alert) error {
	return s.DB.Create(a).Error
}

func (s *Store) RecentAlerts(user string, limit int) ([]Alert, error) {
	if limit <= 0 {
		limit = 20
	}
	q := s.DB.Order("id desc").Limit(limit)
	if user != "" {
		q = q.Where("user = ?", user)
	}
	var out []Alert
	return out, q.Find(&out).Error
}

// PruneOldData enforces 7-day retention + hard row cap on audit_minute, and 30-day retention on alerts.
func (s *Store) PruneOldData(now time.Time, maxAuditRows int64) error {
	cutoffAudit := now.Add(-7 * 24 * time.Hour).Unix()
	if err := s.DB.Where("minute_ts < ?", cutoffAudit).Delete(&AuditMinute{}).Error; err != nil {
		return err
	}
	if maxAuditRows > 0 {
		var cnt int64
		s.DB.Model(&AuditMinute{}).Count(&cnt)
		if cnt > maxAuditRows {
			excess := cnt - maxAuditRows
			var cutoffID uint
			if err := s.DB.Model(&AuditMinute{}).Select("id").Order("id asc").Offset(int(excess)).Limit(1).Scan(&cutoffID).Error; err == nil && cutoffID > 0 {
				_ = s.DB.Where("id < ?", cutoffID).Delete(&AuditMinute{}).Error
			}
		}
	}
	cutoffAlert := now.Add(-30 * 24 * time.Hour)
	return s.DB.Where("created_at < ?", cutoffAlert).Delete(&Alert{}).Error
}
