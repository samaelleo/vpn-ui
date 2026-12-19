package model

// OutboundSubscription stores a saved external subscription source (or imported list)
// used by the Xray Outbound Subscriptions checker tab.
type OutboundSubscription struct {
	Id            int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Name          string `json:"name"`
	Url           string `json:"url"`
	LastFetchedAt int64  `json:"lastFetchedAt"`
	LastError     string `json:"lastError"`
	CreatedAt     int64  `json:"createdAt"`
	UpdatedAt     int64  `json:"updatedAt"`
}

// OutboundSubNode holds one parsed server entry inside an OutboundSubscription along
// with its most recent Check/Scan and URL Test results so users can navigate away
// and return without losing background scan progress or results.
type OutboundSubNode struct {
	Id            int    `json:"id" gorm:"primaryKey;autoIncrement"`
	SubId         int    `json:"subId" gorm:"index;not null"`
	SortOrder     int    `json:"sortOrder"`
	RawLink       string `json:"rawLink"`
	Fingerprint   string `json:"fingerprint" gorm:"index"`
	Remark        string `json:"remark"`
	Protocol      string `json:"protocol"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	OutboundJSON  string `json:"outboundJson"`
	ExitIP        string `json:"exitIp"`
	CountryCode   string `json:"countryCode"`
	Datacenter    string `json:"datacenter"`
	Asn           string `json:"asn"`
	ScanDelay     int64   `json:"scanDelay"`    // ms from Check/Scan (-1 = failed, 0 = untested)
	UrlTestDelay  int64   `json:"urlTestDelay"` // ms from URL Test (-1 = failed, 0 = untested)
	UrlTestCode   int     `json:"urlTestCode"`
	DownloadMbps  float64 `json:"downloadMbps"` // Mbps from Speed Test (-1 = failed, 0 = untested)
	UploadMbps    float64 `json:"uploadMbps"`   // Mbps from Speed Test (-1 = failed, 0 = untested)
	LastError     string  `json:"lastError"`
	LastCheckedAt int64   `json:"lastCheckedAt"`
}
