package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/nexspence-oss/nexspence/internal/cloudauth"
	"github.com/nexspence-oss/nexspence/internal/domain"
	"github.com/nexspence-oss/nexspence/internal/repository"
	"github.com/nexspence-oss/nexspence/internal/service"
	"github.com/nexspence-oss/nexspence/internal/storage"
)

// BlobStoreHandler handles blob store management endpoints.
type BlobStoreHandler struct {
	repo      repository.BlobStoreRepo
	repos     repository.RepositoryRepo
	assets    repository.AssetRepo
	gcSvc     *service.BlobGCService
	blobStore storage.BlobStore
	registry  *storage.Registry
	cloudAuth func() cloudauth.Policy
}

// NewBlobStoreHandler constructs a BlobStoreHandler backed by the given blob store repository.
func NewBlobStoreHandler(repo repository.BlobStoreRepo) *BlobStoreHandler {
	return &BlobStoreHandler{repo: repo}
}

// WithGC wires the blob GC service used to release unreferenced blobs; returns the handler for chaining.
func (h *BlobStoreHandler) WithGC(svc *service.BlobGCService) *BlobStoreHandler {
	h.gcSvc = svc
	return h
}

// WithBlobStore wires the physical blob store used for connection tests; returns the handler for chaining.
func (h *BlobStoreHandler) WithBlobStore(bs storage.BlobStore) *BlobStoreHandler {
	h.blobStore = bs
	return h
}

// WithRegistry wires the blob store registry used to resolve per-store backends; returns the handler for chaining.
func (h *BlobStoreHandler) WithRegistry(r *storage.Registry) *BlobStoreHandler {
	h.registry = r
	return h
}

// WithCloudAuth attaches the source of the outbound cloud-auth policy a gcs
// store on the server's Application Default Credentials is validated against,
// and returns h. It is read on every request, so a policy installed after
// startup applies at once. Without it the process-wide policy is used.
func (h *BlobStoreHandler) WithCloudAuth(policy func() cloudauth.Policy) *BlobStoreHandler {
	h.cloudAuth = policy
	return h
}

// WithUsageDeps wires the repository and asset repos used by the Usage endpoint.
func (h *BlobStoreHandler) WithUsageDeps(repos repository.RepositoryRepo, assets repository.AssetRepo) *BlobStoreHandler {
	h.repos = repos
	h.assets = assets
	return h
}

// List handles GET /service/rest/v1/blobstores
func (h *BlobStoreHandler) List(c *gin.Context) {
	stores, err := h.repo.List(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if stores == nil {
		stores = []domain.BlobStore{}
	}
	c.JSON(http.StatusOK, domain.RedactedBlobStores(stores))
}

// Get handles GET /service/rest/v1/blobstores/:name
func (h *BlobStoreHandler) Get(c *gin.Context) {
	name := c.Param("name")
	bs, err := h.repo.Get(c.Request.Context(), name)
	if errors.Is(err, repository.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "blob store not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, domain.RedactedBlobStore(*bs))
}

// mergeBlobStoreConfig produces the config to persist from the stored one and the
// caller's replacement. The replacement wins wholesale, except for credentials:
// clients read a redacted config (see domain.RedactedBlobStore), so an omitted
// secret_key, account_key, connection_string or sas_token means "unchanged"
// rather than "clear it". Sending an explicit empty value clears the credential.
// The read-only *_set markers a client may echo back are always dropped.
// A request with no config at all (e.g. a quota-only edit) keeps the stored one.
func mergeBlobStoreConfig(stored, updates map[string]any) map[string]any {
	if updates == nil {
		return stored
	}
	secrets := domain.BlobStoreSecretKeys()
	isMarker := func(k string) bool {
		for _, s := range secrets {
			if k == s+"_set" || (s == domain.SecretKeyKey && k == domain.SecretKeySetKey) {
				return true
			}
		}
		return false
	}
	merged := make(map[string]any, len(updates)+len(secrets))
	for k, v := range updates {
		if isMarker(k) {
			continue
		}
		merged[k] = v
	}
	for _, key := range secrets {
		if secret, sent := merged[key]; sent {
			if s, _ := secret.(string); s == "" {
				delete(merged, key)
			}
			continue
		}
		if secret, ok := stored[key].(string); ok && secret != "" {
			merged[key] = secret
		}
	}
	return merged
}

var validFillPolicies = map[string]bool{
	"round_robin":         true,
	"write_to_first_fill": true,
}

// validateAzureConfig rejects ambiguous authentication settings. Azure's
// constructor has a precedence order for legacy configurations, but silently
// choosing one credential over another makes an edit look successful while
// leaving the operator with a different authentication mode than intended.
// An empty credential set is valid and selects the host's Entra ID identity.
func validateAzureConfig(cfg map[string]any) string {
	if cfg == nil {
		return ""
	}
	var configured []string
	for _, key := range []string{"account_key", "connection_string", "sas_token"} {
		if value, ok := cfg[key].(string); ok && strings.TrimSpace(value) != "" {
			configured = append(configured, key)
		}
	}
	if len(configured) > 1 {
		return "azure blob store accepts at most one credential: account_key, connection_string or sas_token"
	}
	return ""
}

// extractMemberIDs pulls member_ids from blob store config, handling []string and []interface{}.
func extractMemberIDs(cfg map[string]any) []string {
	if cfg == nil {
		return nil
	}
	raw := cfg["member_ids"]
	switch v := raw.(type) {
	case []string:
		return v
	case []interface{}:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// validateGroupConfig validates config for a group blob store.
// Returns a non-empty error string on failure.
func (h *BlobStoreHandler) validateGroupConfig(ctx context.Context, cfg map[string]any) string {
	if cfg == nil {
		return "group blob store requires config with fill_policy and member_ids"
	}
	policy, _ := cfg["fill_policy"].(string)
	if !validFillPolicies[policy] {
		return "fill_policy must be 'round_robin' or 'write_to_first_fill'"
	}
	memberIDs := extractMemberIDs(cfg)
	if len(memberIDs) == 0 {
		return "group blob store must have at least one member_id"
	}
	for _, mid := range memberIDs {
		m, err := h.repo.GetByID(ctx, mid)
		if err != nil || m == nil {
			return fmt.Sprintf("member blob store %q not found", mid)
		}
		if m.Type == "group" {
			return fmt.Sprintf("member %q is itself a group — nested groups are not allowed", m.Name)
		}
	}
	return ""
}

// checkNotGroupMember returns a non-empty message if the named store is referenced as a member
// in any group blob store, to prevent orphaned groups.
func (h *BlobStoreHandler) checkNotGroupMember(ctx context.Context, name string) string {
	bs, err := h.repo.Get(ctx, name)
	if err != nil || bs == nil {
		return ""
	}
	all, err := h.repo.List(ctx)
	if err != nil {
		return ""
	}
	for _, g := range all {
		if g.Type != "group" {
			continue
		}
		for _, mid := range extractMemberIDs(g.Config) {
			if mid == bs.ID {
				return fmt.Sprintf("blob store %q is a member of group %q — remove it from the group first", name, g.Name)
			}
		}
	}
	return ""
}

// checkNotReferenced returns a non-empty message if repositories still use the
// named store as blob_store_id, or if assets still live on it. Group members
// routinely hold assets while repository.blob_store_id points at the group, so
// counting repositories alone would miss them. Query errors are left to Delete
// — the FK translation there is the backstop, same as checkNotGroupMember.
func (h *BlobStoreHandler) checkNotReferenced(ctx context.Context, name string) string {
	if h.repos == nil && h.assets == nil {
		return ""
	}
	bs, err := h.repo.Get(ctx, name)
	if err != nil || bs == nil {
		return ""
	}
	if h.repos != nil {
		linked, err := h.repos.ListByBlobStoreID(ctx, bs.ID)
		if err == nil && len(linked) > 0 {
			if len(linked) == 1 {
				return fmt.Sprintf("blob store %q is still assigned to repository %q — reassign or delete that repository first", name, linked[0].Name)
			}
			names := make([]string, 0, len(linked))
			for _, r := range linked {
				names = append(names, r.Name)
			}
			shown := names
			extra := ""
			if len(names) > 3 {
				shown = names[:3]
				extra = fmt.Sprintf(" and %d more", len(names)-3)
			}
			return fmt.Sprintf("blob store %q is still assigned to %d repositories (%s%s) — reassign or delete them first",
				name, len(names), strings.Join(shown, ", "), extra)
		}
	}
	if h.assets != nil {
		n, err := h.assets.CountByBlobStoreID(ctx, bs.ID)
		if err == nil && n > 0 {
			return fmt.Sprintf("blob store %q still holds %d assets — migrate those artifacts to another store or delete them first", name, n)
		}
	}
	return ""
}

// blobStoreInUseMessage turns a translated FK conflict into the same kind of
// operator-facing 409 the pre-checks produce. The constraint name stays out of
// the body: the UI must not see SQL internals, SQLSTATE included.
func blobStoreInUseMessage(name string, err error) string {
	var inUse *repository.InUseError
	if errors.As(err, &inUse) {
		switch inUse.Constraint {
		case "repositories_blob_store_id_fkey":
			return fmt.Sprintf("blob store %q is still assigned to one or more repositories — reassign or delete them first", name)
		case "assets_blob_store_id_fkey":
			return fmt.Sprintf("blob store %q still holds artifacts — migrate or delete those assets first", name)
		}
	}
	return fmt.Sprintf("blob store %q is still in use — detach remaining repositories and assets first", name)
}

// Create handles POST /service/rest/v1/blobstores/:type
func (h *BlobStoreHandler) Create(c *gin.Context) {
	blobType := c.Param("type")

	var bs domain.BlobStore
	if err := c.ShouldBindJSON(&bs); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	bs.Type = blobType
	for _, k := range domain.BlobStoreSecretKeys() {
		delete(bs.Config, k+"_set")
	}
	delete(bs.Config, domain.SecretKeySetKey)
	if bs.Type == "gcs" {
		publishGCSAudit(c, bs.Name, bs.Config)
	}

	if bs.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name is required"})
		return
	}

	if bs.Type == "group" {
		if msg := h.validateGroupConfig(c.Request.Context(), bs.Config); msg != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": msg})
			return
		}
	}
	if bs.Type == "azure" {
		if msg := validateAzureConfig(bs.Config); msg != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": msg})
			return
		}
	}
	if bs.Type == "gcs" {
		if err := storage.ValidateGCSConfig(bs.Config, h.cloudAuthPolicy(), storage.GCSValidateOptions{}); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	if isLocalBlobStoreType(bs.Type) {
		if err := storage.ProbeLocalWritable(localConfigPath(bs.Config)); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	if err := h.repo.Create(c.Request.Context(), &bs); err != nil {
		if conflictOnDuplicateName(c, err) {
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, domain.RedactedBlobStore(bs))
}

// Update handles PUT /service/rest/v1/blobstores/:type/:name
func (h *BlobStoreHandler) Update(c *gin.Context) {
	name := c.Param("name")

	existing, err := h.repo.Get(c.Request.Context(), name)
	if errors.Is(err, repository.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "blob store not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var updates domain.BlobStore
	if err := c.ShouldBindJSON(&updates); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updates.Name = name
	updates.Type = existing.Type
	sentConfig := updates.Config
	if updates.Type == "gcs" {
		publishGCSAudit(c, name, mergeBlobStoreConfig(existing.Config, sentConfig))
	}
	if updates.Type == "gcs" && sentConfig != nil {
		// Before the merge, which would drop a credential that is not a
		// string and turn the store into an ADC store without a word.
		if err := storage.ValidateGCSConfig(sentConfig, h.cloudAuthPolicy(), storage.GCSValidateOptions{Shape: true}); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	updates.Config = mergeBlobStoreConfig(existing.Config, updates.Config)

	if updates.Type == "group" {
		if msg := h.validateGroupConfig(c.Request.Context(), updates.Config); msg != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": msg})
			return
		}
	}
	if updates.Type == "azure" {
		if msg := validateAzureConfig(updates.Config); msg != "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": msg})
			return
		}
	}
	// A quota-only edit (no config) keeps the stored config as it is, valid
	// or not. With a config, the merged result is validated; the operator's
	// ADC policy only when the edit moves the store (C17): its transport
	// gate refuses a token where the policy no longer allows it anyway.
	if updates.Type == "gcs" && sentConfig != nil {
		opts := storage.GCSValidateOptions{SkipPolicy: !gcsTargetChanged(existing.Config, sentConfig, updates.Config)}
		if err := storage.ValidateGCSConfig(updates.Config, h.cloudAuthPolicy(), opts); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	// Probe only when the operator actually moved the store. Every edit
	// merges the stored config, so an unconditional check would also
	// refuse a quota change while the volume is temporarily missing.
	if isLocalBlobStoreType(updates.Type) && updates.Config != nil &&
		localConfigPath(updates.Config) != localConfigPath(existing.Config) {
		if err := storage.ProbeLocalWritable(localConfigPath(updates.Config)); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}

	if err := h.repo.Update(c.Request.Context(), &updates); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if h.registry != nil && existing.ID != "" {
		h.registry.Invalidate(existing.ID)
	}
	c.JSON(http.StatusOK, domain.RedactedBlobStore(updates))
}

// Delete handles DELETE /service/rest/v1/blobstores/:name
func (h *BlobStoreHandler) Delete(c *gin.Context) {
	name := c.Param("name")
	ctx := c.Request.Context()
	if msg := h.checkNotGroupMember(ctx, name); msg != "" {
		c.JSON(http.StatusConflict, gin.H{"error": msg})
		return
	}
	if msg := h.checkNotReferenced(ctx, name); msg != "" {
		c.JSON(http.StatusConflict, gin.H{"error": msg})
		return
	}
	// The ID is only known from the row: read it before it is gone, so the
	// registry can drop the store's cached instance afterwards.
	var id string
	if existing, err := h.repo.Get(ctx, name); err == nil && existing != nil {
		id = existing.ID
	}
	if err := h.repo.Delete(ctx, name); err != nil {
		if errors.Is(err, repository.ErrInUse) {
			c.JSON(http.StatusConflict, gin.H{"error": blobStoreInUseMessage(name, err)})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if h.registry != nil && id != "" {
		h.registry.Invalidate(id)
	}
	c.Status(http.StatusNoContent)
}

// PresignGet handles GET /api/v1/blobstores/:name/presign
// Query params: key=<blobKey>, ttl=<seconds> (default 3600).
// Returns a presigned download URL (S3 and Azure stores only).
func (h *BlobStoreHandler) PresignGet(c *gin.Context) {
	// The key is caller-supplied and repository RBAC never sees it, so this is
	// an admin operation wherever it ends up mounted.
	if !requireAdmin(c) {
		return
	}
	ps, ok := h.blobStore.(storage.PresignableStore)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "presigned URLs are only supported for S3 and Azure blob stores"})
		return
	}
	key := c.Query("key")
	if key == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "key query parameter is required"})
		return
	}
	ttlSec := int64(3600)
	if v := c.Query("ttl"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "ttl must be a positive integer (seconds)"})
			return
		}
		ttlSec = n
	}
	url, err := ps.PresignGetURL(c.Request.Context(), key, time.Duration(ttlSec)*time.Second)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"url": url, "ttl_seconds": ttlSec})
}

// PresignPut handles POST /api/v1/blobstores/:name/presign
// Body JSON: {"key": "<blobKey>", "ttl": <seconds>}
// Returns a presigned upload URL (S3 and Azure stores only).
func (h *BlobStoreHandler) PresignPut(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	ps, ok := h.blobStore.(storage.PresignableStore)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "presigned URLs are only supported for S3 and Azure blob stores"})
		return
	}
	var req struct {
		Key string `json:"key"`
		TTL int64  `json:"ttl"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Key == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "key is required"})
		return
	}
	ttlSec := req.TTL
	if ttlSec <= 0 {
		ttlSec = 3600
	}
	url, err := ps.PresignPutURL(c.Request.Context(), req.Key, time.Duration(ttlSec)*time.Second)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"url": url, "ttl_seconds": ttlSec})
}

// ConfigureLifecycle handles PUT /api/v1/blobstores/:name/lifecycle
// Body JSON: {"expiration_days": 30}  (0 = remove all rules)
// S3 stores only.
func (h *BlobStoreHandler) ConfigureLifecycle(c *gin.Context) {
	if !requireAdmin(c) {
		return
	}
	ps, ok := h.blobStore.(storage.PresignableStore)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "lifecycle configuration is only supported for S3 blob stores"})
		return
	}
	var req struct {
		ExpirationDays int32 `json:"expiration_days"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.ExpirationDays < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "expiration_days must be >= 0 (0 removes all rules)"})
		return
	}
	if err := ps.ConfigureLifecycle(c.Request.Context(), req.ExpirationDays); err != nil {
		if errors.Is(err, storage.ErrLifecycleUnsupported) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"expiration_days": req.ExpirationDays})
}

// LinkedRepoInfo is one row in the Usage response: a repository that uses the blob store.
type LinkedRepoInfo struct {
	Name      string `json:"name"`
	Format    string `json:"format"`
	Type      string `json:"type"`
	BytesUsed int64  `json:"bytesUsed"`
}

// Usage handles GET /api/v1/blob-stores/:name/usage
// Returns the store details plus the repositories that use it and per-repo byte counts.
// For group blob stores, aggregates across all member stores.
func (h *BlobStoreHandler) Usage(c *gin.Context) {
	if h.repos == nil || h.assets == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "usage deps not configured"})
		return
	}
	name := c.Param("name")
	ctx := c.Request.Context()

	bs, err := h.repo.Get(ctx, name)
	if errors.Is(err, repository.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "blob store not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if bs.Type == "group" {
		h.usageGroup(ctx, c, bs)
		return
	}

	linked, err := h.repos.ListByBlobStoreID(ctx, bs.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	info := make([]LinkedRepoInfo, 0, len(linked))
	var total int64
	for _, r := range linked {
		used, _ := h.assets.SumSizeByRepo(ctx, r.Name)
		info = append(info, LinkedRepoInfo{
			Name:      r.Name,
			Format:    string(r.Format),
			Type:      string(r.Type),
			BytesUsed: used,
		})
		total += used
	}

	// The usage payload embeds the whole store — redact it like every
	// other response, or an admin reading usage gets raw credentials that
	// List/Get deliberately strip.
	resp := gin.H{
		"store":              domain.RedactedBlobStore(*bs),
		"linkedRepositories": info,
		"totalAssetBytes":    total,
	}
	if bs.QuotaBytes != nil {
		resp["quotaRemaining"] = *bs.QuotaBytes - bs.UsedBytes
	}
	c.JSON(http.StatusOK, resp)
}

type memberUsage struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	UsedBytes  int64  `json:"usedBytes"`
	QuotaBytes *int64 `json:"quotaBytes,omitempty"`
}

func (h *BlobStoreHandler) usageGroup(ctx context.Context, c *gin.Context, group *domain.BlobStore) {
	memberIDs := extractMemberIDs(group.Config)
	var members []memberUsage
	var totalUsed, totalQuota int64
	hasQuota := true

	var allRepos []LinkedRepoInfo
	var totalAssetBytes int64

	for _, mid := range memberIDs {
		m, err := h.repo.GetByID(ctx, mid)
		if err != nil || m == nil {
			continue
		}
		mu := memberUsage{ID: m.ID, Name: m.Name, UsedBytes: m.UsedBytes, QuotaBytes: m.QuotaBytes}
		members = append(members, mu)
		totalUsed += m.UsedBytes
		if m.QuotaBytes == nil {
			hasQuota = false
		} else {
			totalQuota += *m.QuotaBytes
		}

		linked, err := h.repos.ListByBlobStoreID(ctx, m.ID)
		if err != nil {
			continue
		}
		for _, r := range linked {
			used, _ := h.assets.SumSizeByRepo(ctx, r.Name)
			allRepos = append(allRepos, LinkedRepoInfo{
				Name:      r.Name,
				Format:    string(r.Format),
				Type:      string(r.Type),
				BytesUsed: used,
			})
			totalAssetBytes += used
		}
	}

	resp := gin.H{
		"store":              domain.RedactedBlobStore(*group),
		"members":            members,
		"memberTotalUsed":    totalUsed,
		"linkedRepositories": allRepos,
		"totalAssetBytes":    totalAssetBytes,
	}
	if hasQuota {
		resp["memberTotalQuota"] = totalQuota
		resp["quotaRemaining"] = totalQuota - totalUsed
	}
	c.JSON(http.StatusOK, resp)
}

// TestConnection handles POST /api/v1/blobstores/test.
// Body: {"type": "s3"|"azure"|"local", "config": {...}}
// Tries to connect and returns {"ok": true} or {"ok": false, "error": "..."}.
func (h *BlobStoreHandler) TestConnection(c *gin.Context) {
	var req struct {
		Type   string         `json:"type"`
		Config map[string]any `json:"config"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Type == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "type is required"})
		return
	}
	if req.Type == "azure" {
		if msg := validateAzureConfig(req.Config); msg != "" {
			c.JSON(http.StatusOK, gin.H{"ok": false, "error": msg})
			return
		}
	}
	if req.Type == "gcs" {
		publishGCSAudit(c, "", req.Config)
		// Before anything is built: a refused config contacts nothing it
		// names, and the message (for the admin) names the key at fault.
		if err := storage.ValidateGCSConfig(req.Config, h.cloudAuthPolicy(), storage.GCSValidateOptions{}); err != nil {
			c.JSON(http.StatusOK, gin.H{"ok": false, "error": err.Error()})
			return
		}
	}

	// Exists() on a local store is a read of a directory that may already
	// exist on a read-only volume; a write probe is what the operator needs.
	if isLocalBlobStoreType(req.Type) {
		if err := storage.ProbeLocalWritable(localConfigPath(req.Config)); err != nil {
			c.JSON(http.StatusOK, gin.H{"ok": false, "error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"ok": true})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()

	bs, err := storage.NewFromConfig(ctx, req.Type, req.Config)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "error": testConnectionError(req.Type, req.Config, err)})
		return
	}
	// A store built for one test is not cached anywhere: release it.
	if closer, ok := bs.(io.Closer); ok {
		defer func() { _ = closer.Close() }()
	}

	// Probe the store: HeadObject on a sentinel key is a cheap connectivity check.
	_, probeErr := bs.Exists(ctx, "__health__")
	if probeErr != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "error": testConnectionError(req.Type, req.Config, probeErr)})
		return
	}

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// RecomputeUsage handles POST /api/v1/blobstores/recompute-usage
// It restates every store's used_bytes from the assets that reference it — one
// size per stored object, however many assets name it — and answers with the
// repaired stores. Deployments upgraded past the per-asset accounting are
// repaired once by migration 024; this is the way back for drift found later: a
// store emptied out of band, a restored backup, a write that raced a recompute.
func (h *BlobStoreHandler) RecomputeUsage(c *gin.Context) {
	ctx := c.Request.Context()
	if err := h.repo.RecomputeUsedBytes(ctx); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	stores, err := h.repo.List(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if stores == nil {
		stores = []domain.BlobStore{}
	}
	c.JSON(http.StatusOK, domain.RedactedBlobStores(stores))
}

// Compact handles POST /api/v1/blobstores/:name/compact
// Query params: ?dry_run=true reports orphans without deleting;
// ?min_age=24h overrides the configured grace period (0/absent → server default).
func (h *BlobStoreHandler) Compact(c *gin.Context) {
	if h.gcSvc == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "GC service not configured"})
		return
	}
	name := c.Param("name")
	opts := service.GCOptions{DryRun: c.Query("dry_run") == "true"}
	if raw := c.Query("min_age"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid min_age: " + err.Error()})
			return
		}
		opts.MinAge = d
	}
	result, err := h.gcSvc.CompactStore(c.Request.Context(), name, opts)
	if errors.Is(err, service.ErrGroupStoreNotCompactable) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

// isLocalBlobStoreType reports whether t is a filesystem store. The rest of
// the storage layer treats an empty type as local (see newFromDescriptor).
func isLocalBlobStoreType(t string) bool {
	return t == "local" || t == ""
}

func localConfigPath(cfg map[string]any) string {
	path, _ := cfg["path"].(string)
	if path == "" {
		return storage.DefaultLocalBasePath
	}
	return path
}

// cloudAuthPolicy returns the outbound cloud-auth policy in force: the one
// wired with WithCloudAuth, else the process-wide one.
func (h *BlobStoreHandler) cloudAuthPolicy() cloudauth.Policy {
	if h.cloudAuth != nil {
		return h.cloudAuth()
	}
	return cloudauth.Current()
}

// gcsTargetSettings are the gcs settings an edit is said to change (spec 50,
// C17): where the store points and which identity it uses.
var gcsTargetSettings = []string{"bucket", "endpoint", "anonymous"}

// gcsTargetChanged reports whether an edit of a gcs store changes a value
// the operator's ADC policy cares about, against the stored row. A setting
// left out and its zero value are the same; a credential is changed by
// sending a different one or by sending "" (back to ADC), and is unchanged
// when omitted — the merge keeps the stored one.
func gcsTargetChanged(stored, sent, merged map[string]any) bool {
	for _, k := range gcsTargetSettings {
		if !gcsSameSetting(stored[k], merged[k]) {
			return true
		}
	}
	if v, ok := sent["credentials_json"]; ok {
		s, _ := v.(string)
		if s == "" || !gcsSameSetting(stored["credentials_json"], v) {
			return true
		}
	}
	return false
}

func gcsSameSetting(a, b any) bool {
	zero := func(v any) any {
		switch x := v.(type) {
		case nil:
			return nil
		case string:
			if x == "" {
				return nil
			}
		case bool:
			if !x {
				return nil
			}
		}
		return v
	}
	return reflect.DeepEqual(zero(a), zero(b))
}

// testConnectionError is the message a failed connection test answers with.
// For gcs it is the fixed text of the failure's class, with a hint when an
// ADC store ran out of time. When access is denied to a store with its own
// service account key, it names that account (read from the key the admin
// just sent), which IAM has to be granted to — never anything Google's
// answer said.
func testConnectionError(typ string, cfg map[string]any, err error) string {
	msg := err.Error()
	var gerr *storage.GCSError
	if typ != "gcs" || !errors.As(err, &gerr) {
		return msg
	}
	if gerr.Kind() != "access_denied" {
		// Out of time with the server's ADC: the SDK reports only the
		// expired context, and the likely cause is a token that never
		// arrived (spec 50, C20), so the message says so.
		if storage.GCSMode(cfg) == storage.GCSModeADC && errors.Is(err, context.DeadlineExceeded) {
			return msg + ": no answer within the time limit; the credentials (the server's Application Default Credentials) may be unavailable"
		}
		return msg
	}
	creds, _ := cfg["credentials_json"].(string)
	var key struct {
		ClientEmail string `json:"client_email"`
	}
	if creds == "" || json.Unmarshal([]byte(creds), &key) != nil || key.ClientEmail == "" {
		return msg
	}
	return msg + " for service account " + key.ClientEmail
}

// publishGCSAudit hands the audit middleware what a gcs store's event records
// (spec 50, R28): its name when there is one, its credential mode and its
// endpoint's host. It runs before validation, so a refused request carries
// it too. Neither the credential nor the endpoint itself is recorded: the
// endpoint can carry userinfo, a path or a query.
func publishGCSAudit(c *gin.Context, name string, cfg map[string]any) {
	data := map[string]any{
		"mode":          storage.GCSMode(cfg),
		"endpoint_host": storage.GCSEndpointHost(cfg),
	}
	if name != "" {
		data["blobstore"] = name
	}
	c.Set("audit_blobstore", data)
}
