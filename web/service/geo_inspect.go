package service

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mhsanaei/3x-ui/v2/config"
	"github.com/xtls/xray-core/app/router"
	"google.golang.org/protobuf/proto"
)

const (
	geoInspectKindGeoip      = "geoip"
	geoInspectKindGeosite    = "geosite"
	geoInspectCacheMaxFiles  = 4
	geoInspectDefaultLimit   = 200
	geoInspectMaxLimit       = 500
)

var (
	ErrGeoFileNotFound     = errors.New("geofile_not_found")
	ErrGeoCategoryNotFound = errors.New("geo_category_not_found")
	ErrGeoInvalidKind      = errors.New("geo_invalid_kind")
)

type GeoFileSummary struct {
	FileName    string `json:"fileName"`
	Kind        string `json:"kind"`
	SizeBytes   int64  `json:"sizeBytes"`
	UpdatedAtMs int64  `json:"updatedAtMs"`
}

type GeoCategorySummary struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type GeoFileCategoriesResult struct {
	FileName    string               `json:"fileName"`
	Kind        string               `json:"kind"`
	SizeBytes   int64                `json:"sizeBytes"`
	UpdatedAtMs int64                `json:"updatedAtMs"`
	Categories  []GeoCategorySummary `json:"categories"`
}

type GeoCategoryItem struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type GeoCategoryItemsResult struct {
	FileName string            `json:"fileName"`
	Kind     string            `json:"kind"`
	Category string            `json:"category"`
	Total    int               `json:"total"`
	HasMore  bool              `json:"hasMore"`
	Items    []GeoCategoryItem `json:"items"`
}

type geoInspectCacheEntry struct {
	path        string
	kind        string
	sizeBytes   int64
	modUnixNano int64
	updatedAtMs int64
	lastUsed    int64
	categories  []GeoCategorySummary
	byCategory  map[string][]GeoCategoryItem
}

var geoInspectCache = struct {
	sync.Mutex
	seq   int64
	files map[string]*geoInspectCacheEntry
}{
	files: make(map[string]*geoInspectCacheEntry),
}

type GeoInspectService struct{}

func inferGeoFileKind(fileName, kindHint string) string {
	switch strings.ToLower(strings.TrimSpace(kindHint)) {
	case geoInspectKindGeoip:
		return geoInspectKindGeoip
	case geoInspectKindGeosite:
		return geoInspectKindGeosite
	}
	lower := strings.ToLower(strings.TrimSpace(fileName))
	if strings.HasPrefix(lower, "geoip") {
		return geoInspectKindGeoip
	}
	return geoInspectKindGeosite
}

// ListGeoFiles returns installed .dat geofiles across the configured bin directory
// and fallback asset dirs, ordered with built-ins first then sorted custom files.
func (s *GeoInspectService) ListGeoFiles(kindFilter string) ([]GeoFileSummary, error) {
	kindFilter = strings.ToLower(strings.TrimSpace(kindFilter))
	if kindFilter != "" && kindFilter != geoInspectKindGeoip && kindFilter != geoInspectKindGeosite {
		return nil, ErrGeoInvalidKind
	}

	seen := make(map[string]struct{})
	ordered := make([]GeoFileSummary, 0)

	addIfValid := func(fileName, path string) {
		if _, exists := seen[fileName]; exists {
			return
		}
		info, err := os.Stat(path)
		if err != nil || info.IsDir() || info.Size() < minBytesFor(fileName) {
			return
		}
		kind := inferGeoFileKind(fileName, "")
		if kindFilter != "" && kind != kindFilter {
			return
		}
		seen[fileName] = struct{}{}
		ordered = append(ordered, GeoFileSummary{
			FileName:    fileName,
			Kind:        kind,
			SizeBytes:   info.Size(),
			UpdatedAtMs: info.ModTime().UnixMilli(),
		})
	}

	for _, name := range builtinGeofileOrder {
		if path, ok := geofileInstalled(name); ok {
			addIfValid(name, path)
		}
	}

	var extraNames []string
	extraSeen := make(map[string]struct{})
	dirs := append([]string{config.GetBinFolderPath()}, fallbackAssetDirs...)
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if _, ok := seen[name]; ok {
				continue
			}
			if _, ok := extraSeen[name]; ok {
				continue
			}
			if !isSafeGeofileName(name) {
				continue
			}
			extraSeen[name] = struct{}{}
			extraNames = append(extraNames, name)
		}
	}
	sort.Strings(extraNames)
	for _, name := range extraNames {
		if path, ok := geofileInstalled(name); ok {
			addIfValid(name, path)
		}
	}

	return ordered, nil
}

// GetGeoFileCategories returns metadata and alphabetically sorted categories
// with item counts for the requested .dat file.
func (s *GeoInspectService) GetGeoFileCategories(fileName, kindHint string) (*GeoFileCategoriesResult, error) {
	entry, err := loadGeoInspectEntry(fileName, kindHint)
	if err != nil {
		return nil, err
	}
	cats := make([]GeoCategorySummary, len(entry.categories))
	copy(cats, entry.categories)
	return &GeoFileCategoriesResult{
		FileName:    filepath.Base(strings.TrimSpace(fileName)),
		Kind:        entry.kind,
		SizeBytes:   entry.sizeBytes,
		UpdatedAtMs: entry.updatedAtMs,
		Categories:  cats,
	}, nil
}

// GetGeoCategoryItems returns filtered and paginated rules/CIDRs inside one category.
func (s *GeoInspectService) GetGeoCategoryItems(fileName, kindHint, category, query string, offset, limit int) (*GeoCategoryItemsResult, error) {
	entry, err := loadGeoInspectEntry(fileName, kindHint)
	if err != nil {
		return nil, err
	}
	catKey := strings.ToLower(strings.TrimSpace(category))
	items, exists := entry.byCategory[catKey]
	if !exists {
		return nil, ErrGeoCategoryNotFound
	}

	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = geoInspectDefaultLimit
	} else if limit > geoInspectMaxLimit {
		limit = geoInspectMaxLimit
	}

	q := strings.ToLower(strings.TrimSpace(query))
	matched := make([]GeoCategoryItem, 0)
	total := 0
	if q == "" {
		total = len(items)
		if offset < total {
			end := offset + limit
			if end > total {
				end = total
			}
			matched = append(matched, items[offset:end]...)
		}
	} else {
		for _, it := range items {
			valLower := strings.ToLower(it.Value)
			if !strings.Contains(valLower, q) && !strings.Contains(it.Type+":"+valLower, q) {
				continue
			}
			if total >= offset && len(matched) < limit {
				matched = append(matched, it)
			}
			total++
		}
	}

	return &GeoCategoryItemsResult{
		FileName: filepath.Base(strings.TrimSpace(fileName)),
		Kind:     entry.kind,
		Category: catKey,
		Total:    total,
		HasMore:  offset+len(matched) < total,
		Items:    matched,
	}, nil
}

func loadGeoInspectEntry(fileName, kindHint string) (*geoInspectCacheEntry, error) {
	fileName = strings.TrimSpace(fileName)
	if !isSafeGeofileName(fileName) {
		return nil, ErrCustomGeoPathTraversal
	}
	path, ok := geofileInstalled(fileName)
	if !ok {
		return nil, ErrGeoFileNotFound
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return nil, ErrGeoFileNotFound
	}
	kind := inferGeoFileKind(fileName, kindHint)
	size := info.Size()
	mtime := info.ModTime().UnixNano()
	updatedMs := info.ModTime().UnixMilli()
	cacheKey := kind + "|" + path

	geoInspectCache.Lock()
	if cached, found := geoInspectCache.files[cacheKey]; found && cached.sizeBytes == size && cached.modUnixNano == mtime {
		geoInspectCache.seq++
		cached.lastUsed = geoInspectCache.seq
		geoInspectCache.Unlock()
		return cached, nil
	}
	geoInspectCache.Unlock()

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	byCategory, err := parseGeoDatBytes(raw, kind)
	if err != nil {
		return nil, err
	}

	cats := make([]GeoCategorySummary, 0, len(byCategory))
	for name, items := range byCategory {
		cats = append(cats, GeoCategorySummary{
			Name:  name,
			Count: len(items),
		})
	}
	sort.Slice(cats, func(i, j int) bool {
		return cats[i].Name < cats[j].Name
	})

	entry := &geoInspectCacheEntry{
		path:        path,
		kind:        kind,
		sizeBytes:   size,
		modUnixNano: mtime,
		updatedAtMs: updatedMs,
		categories:  cats,
		byCategory:  byCategory,
	}

	geoInspectCache.Lock()
	if len(geoInspectCache.files) >= geoInspectCacheMaxFiles {
		var oldestKey string
		var oldestSeq int64
		first := true
		for k, v := range geoInspectCache.files {
			if first || v.lastUsed < oldestSeq {
				first = false
				oldestKey = k
				oldestSeq = v.lastUsed
			}
		}
		if oldestKey != "" {
			delete(geoInspectCache.files, oldestKey)
		}
	}
	geoInspectCache.seq++
	entry.lastUsed = geoInspectCache.seq
	geoInspectCache.files[cacheKey] = entry
	geoInspectCache.Unlock()

	return entry, nil
}

func parseGeoDatBytes(raw []byte, kind string) (map[string][]GeoCategoryItem, error) {
	byCategory := make(map[string][]GeoCategoryItem)
	if kind == geoInspectKindGeoip {
		var list router.GeoIPList
		if err := proto.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("decode geoip dat: %w", err)
		}
		for _, entry := range list.GetEntry() {
			code := strings.ToLower(strings.TrimSpace(entry.GetCountryCode()))
			if code == "" {
				continue
			}
			cidrs := entry.GetCidr()
			items := make([]GeoCategoryItem, 0, len(cidrs))
			for _, c := range cidrs {
				ipBytes := c.GetIp()
				if len(ipBytes) != net.IPv4len && len(ipBytes) != net.IPv6len {
					continue
				}
				items = append(items, GeoCategoryItem{
					Type:  "cidr",
					Value: net.IP(ipBytes).String() + "/" + strconv.Itoa(int(c.GetPrefix())),
				})
			}
			byCategory[code] = append(byCategory[code], items...)
		}
		return byCategory, nil
	}

	var list router.GeoSiteList
	if err := proto.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("decode geosite dat: %w", err)
	}
	for _, entry := range list.GetEntry() {
		code := strings.ToLower(strings.TrimSpace(entry.GetCountryCode()))
		if code == "" {
			continue
		}
		domains := entry.GetDomain()
		items := make([]GeoCategoryItem, 0, len(domains))
		for _, d := range domains {
			val := strings.TrimSpace(d.GetValue())
			if val == "" {
				continue
			}
			var dType string
			switch d.GetType() {
			case router.Domain_Full:
				dType = "full"
			case router.Domain_Domain:
				dType = "domain"
			case router.Domain_Plain:
				dType = "keyword"
			case router.Domain_Regex:
				dType = "regexp"
			default:
				dType = "domain"
			}
			items = append(items, GeoCategoryItem{
				Type:  dType,
				Value: val,
			})
		}
		byCategory[code] = append(byCategory[code], items...)
	}
	return byCategory, nil
}

// ClearGeoInspectCache clears cached parsed geofiles (used in tests and after geofile updates).
func ClearGeoInspectCache() {
	geoInspectCache.Lock()
	geoInspectCache.files = make(map[string]*geoInspectCacheEntry)
	geoInspectCache.seq = 0
	geoInspectCache.Unlock()
	_ = time.Now()
}
