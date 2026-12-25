package policy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/homesnitch/homesnitch/internal/model"
	"github.com/homesnitch/homesnitch/internal/storage"
)

// BundleSchemaVersion is the config bundle format written by ExportBundle.
const BundleSchemaVersion = 1

var (
	// ErrBundleSignature is returned when a bundle's sha256 does not match its
	// canonical contents.
	ErrBundleSignature = errors.New("bundle signature mismatch")
	// ErrBundleSchema is returned for unsupported schema versions.
	ErrBundleSchema = errors.New("unsupported bundle schema version")
	// ErrBundleInvalid is returned for malformed bundle contents.
	ErrBundleInvalid = errors.New("invalid bundle")
)

// ExportBundle builds a signed configuration bundle containing every
// owner-controlled setting: device names/classes/telemetry switches, per-device
// domain overrides (keyed by primary MAC so they survive a fresh install),
// schedules, and playbooks.
func ExportBundle(ctx context.Context, store *storage.Store, now time.Time) (model.ConfigBundle, error) {
	b := model.ConfigBundle{
		SchemaVersion: BundleSchemaVersion,
		ExportedAt:    now.Unix(),
		Devices:       []model.BundleDevice{},
		Overrides:     []model.DomainOverride{},
		Schedules:     []model.Schedule{},
		Playbooks:     map[string]bool{},
	}
	devices, err := store.ListDevices(ctx)
	if err != nil {
		return b, fmt.Errorf("export: list devices: %w", err)
	}
	for _, d := range devices {
		b.Devices = append(b.Devices, model.BundleDevice{
			PrimaryMAC:     d.PrimaryMAC,
			CustomName:     d.CustomName,
			PolicyClass:    d.PolicyClass,
			DeviceType:     d.DeviceType,
			BlockTelemetry: d.BlockTelemetry,
		})
	}
	overrides, err := store.ListAllDomainOverrides(ctx)
	if err != nil {
		return b, fmt.Errorf("export: list overrides: %w", err)
	}
	b.Overrides = overrides
	schedules, err := store.ListSchedules(ctx)
	if err != nil {
		return b, fmt.Errorf("export: list schedules: %w", err)
	}
	b.Schedules = schedules
	b.Playbooks = store.AllPlaybooks(ctx)
	if b.Playbooks == nil {
		b.Playbooks = map[string]bool{}
	}
	if err := SignBundle(&b); err != nil {
		return b, err
	}
	return b, nil
}

// canonicalBundle returns the deterministic form of a bundle used for hashing:
// SHA256 cleared, nil slices replaced by empty ones, devices sorted by MAC,
// overrides by (device, domain), and schedules by ID.
func canonicalBundle(b model.ConfigBundle) model.ConfigBundle {
	c := b
	c.SHA256 = ""
	c.Devices = append([]model.BundleDevice{}, b.Devices...)
	c.Overrides = append([]model.DomainOverride{}, b.Overrides...)
	c.Schedules = append([]model.Schedule{}, b.Schedules...)
	if b.Playbooks != nil {
		c.Playbooks = make(map[string]bool, len(b.Playbooks))
		for k, v := range b.Playbooks {
			c.Playbooks[k] = v
		}
	}
	sort.SliceStable(c.Devices, func(i, j int) bool {
		mi := strings.ToLower(strings.TrimSpace(c.Devices[i].PrimaryMAC))
		mj := strings.ToLower(strings.TrimSpace(c.Devices[j].PrimaryMAC))
		if mi != mj {
			return mi < mj
		}
		return c.Devices[i].CustomName < c.Devices[j].CustomName
	})
	sort.SliceStable(c.Overrides, func(i, j int) bool {
		di := strings.ToLower(strings.TrimSpace(c.Overrides[i].DeviceID))
		dj := strings.ToLower(strings.TrimSpace(c.Overrides[j].DeviceID))
		if di != dj {
			return di < dj
		}
		if c.Overrides[i].Domain != c.Overrides[j].Domain {
			return c.Overrides[i].Domain < c.Overrides[j].Domain
		}
		return c.Overrides[i].Action < c.Overrides[j].Action
	})
	sort.SliceStable(c.Schedules, func(i, j int) bool {
		if c.Schedules[i].ID != c.Schedules[j].ID {
			return c.Schedules[i].ID < c.Schedules[j].ID
		}
		return c.Schedules[i].Name < c.Schedules[j].Name
	})
	return c
}

// BundleDigest computes the lowercase hex SHA-256 of the canonical compact
// JSON encoding of b (with the sha256 field set to "").
func BundleDigest(b model.ConfigBundle) (string, error) {
	c := canonicalBundle(b)
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// SignBundle fills SchemaVersion (when zero) and SHA256.
func SignBundle(b *model.ConfigBundle) error {
	if b.SchemaVersion == 0 {
		b.SchemaVersion = BundleSchemaVersion
	}
	digest, err := BundleDigest(*b)
	if err != nil {
		return err
	}
	b.SHA256 = digest
	return nil
}

// VerifyBundle checks the schema version, signature, and field validity of b.
func VerifyBundle(b model.ConfigBundle) error {
	if b.SchemaVersion != BundleSchemaVersion {
		return fmt.Errorf("%w: %d", ErrBundleSchema, b.SchemaVersion)
	}
	sig := strings.ToLower(strings.TrimSpace(b.SHA256))
	if len(sig) != sha256.Size*2 {
		return fmt.Errorf("%w: missing sha256", ErrBundleInvalid)
	}
	if _, err := hex.DecodeString(sig); err != nil {
		return fmt.Errorf("%w: malformed sha256", ErrBundleInvalid)
	}
	want, err := BundleDigest(b)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return ErrBundleSignature
	}
	for _, bd := range b.Devices {
		if strings.TrimSpace(bd.PrimaryMAC) == "" {
			return fmt.Errorf("%w: device with empty primary_mac", ErrBundleInvalid)
		}
		if !bd.PolicyClass.Valid() {
			return fmt.Errorf("%w: invalid policy class %q for %s", ErrBundleInvalid, bd.PolicyClass, bd.PrimaryMAC)
		}
	}
	for _, o := range b.Overrides {
		if strings.TrimSpace(o.DeviceID) == "" || strings.TrimSpace(o.Domain) == "" {
			return fmt.Errorf("%w: override needs device_id and domain", ErrBundleInvalid)
		}
		if o.Action != "allow" && o.Action != "block" {
			return fmt.Errorf("%w: override %s has invalid action %q", ErrBundleInvalid, o.Domain, o.Action)
		}
	}
	for _, sc := range b.Schedules {
		if err := storage.ValidateSchedule(sc); err != nil {
			return fmt.Errorf("%w: schedule %q: %v", ErrBundleInvalid, sc.Name, err)
		}
	}
	for k := range b.Playbooks {
		if _, err := storage.NormalizePlaybookKey(k); err != nil {
			return fmt.Errorf("%w: %v", ErrBundleInvalid, err)
		}
	}
	return nil
}

// ImportBundle verifies b and applies it transactionally to store.
func ImportBundle(ctx context.Context, store *storage.Store, b model.ConfigBundle) error {
	if err := VerifyBundle(b); err != nil {
		return err
	}
	return store.ImportBundle(ctx, b)
}

// ExportSigned is the Engine method form of ExportBundle.
func (e *Engine) ExportSigned(ctx context.Context) (model.ConfigBundle, error) {
	return ExportBundle(ctx, e.store, e.now())
}
