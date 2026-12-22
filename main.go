package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Hop один узел на маршруте
type Hop struct {
	TTL      int           // номер прыжка
	IP       string        // IP-адрес маршрутизатора
	Host     string        // имя хоста (reverse DNS)
	RTT      time.Duration // время отклика
	Timeout  bool          // флаг таймаута
	Location *Location     //
}

// TraceResult результат всей трассировки
type TraceResult struct {
	Target string // целевой IP-адрес
	Hops   []Hop  // срез всех прыжков
}

type Location struct {
	IP          string  `json:"ip"`
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	Region      string  `json:"region"`
	City        string  `json:"city"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	ISP         string  `json:"isp"`
	Org         string  `json:"org"`
	AS          string  `json:"as"`
}

type RoutePoint struct {
	Hop       int
	IP        string
	Host      string
	Location  *Location
	RTT       time.Duration
	IsTimeout bool
}

type MapData struct {
	Target      string
	GeneratedAt string
	Points      []RoutePoint
}

const (
	maxHops    = 30
	timeout    = 3 * time.Second
	packetSize = 52
)

var httpClient = &http.Client{Timeout: 10 * time.Second}

// htmlTemplate — упрощённый HTML-шаблон.
// Ветвление по IsTimeout и Location защищает от обращения к полям nil-указателя.
const htmlTemplate = `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Route to {{.Target}}</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<style>
  * { box-sizing: border-box; }
  body { margin: 0; display: flex; height: 100vh; font-family: system-ui, sans-serif; }
  #sidebar { width: 340px; overflow-y: auto; padding: 16px; background: #f5f6f8; border-right: 1px solid #d9dce1; }
  #sidebar h1 { font-size: 18px; margin: 0 0 4px; }
  .meta { color: #6b7280; font-size: 12px; margin: 0 0 12px; }
  .hop { background: #fff; border-left: 4px solid #2563eb; border-radius: 6px; padding: 8px 10px; margin-bottom: 8px; font-size: 13px; box-shadow: 0 1px 2px rgba(0,0,0,.08); }
  .hop.timeout { border-left-color: #9ca3af; color: #6b7280; }
  .hop .num { font-weight: 700; margin-right: 6px; }
  .hop .sub { color: #6b7280; font-size: 12px; margin-top: 2px; }
  #map { flex: 1; }
</style>
</head>
<body>
<aside id="sidebar">
  <h1>Route to {{.Target}}</h1>
  <p class="meta">Generated at: {{.GeneratedAt}}</p>
  {{range .Points}}
    {{if .IsTimeout}}
    <div class="hop timeout"><span class="num">#{{.Hop}}</span>* * * (timeout)</div>
    {{else}}
    <div class="hop">
      <span class="num">#{{.Hop}}</span>{{.IP}}{{if .Host}} ({{.Host}}){{end}}
      <div class="sub">{{if .Location}}{{.Location.City}}, {{.Location.Country}}{{else}}unknown{{end}} · {{.RTT}}</div>
    </div>
    {{end}}
  {{end}}
</aside>
<div id="map"></div>

<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script>
  const points = [
  {{range .Points}}{{if and (not .IsTimeout) .Location (or .Location.Latitude .Location.Longitude)}}
    { hop: {{.Hop}}, ip: {{.IP}}, host: {{.Host}}, city: {{.Location.City}}, country: {{.Location.Country}}, isp: {{.Location.ISP}}, rtt: {{.RTT.String}}, lat: {{.Location.Latitude}}, lng: {{.Location.Longitude}} },
  {{end}}{{end}}
  ];

  const map = L.map('map');
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 19,
    attribution: '&copy; OpenStreetMap contributors'
  }).addTo(map);

  function popupFor(p, label) {
	  const box = document.createElement('div');
	  const lines = [
		label,
		'Hop ' + p.hop + ': ' + p.ip,
		p.host,
		p.city + ', ' + p.country,
		p.isp,
		'RTT: ' + p.rtt
	  ];
	  lines.forEach(function (text, i) {
		if (!text) return;
		const el = document.createElement(i === 0 ? 'b' : 'div');
		el.textContent = text;
		box.appendChild(el);
	  });
	  return box;
	}

  if (points.length === 0) {
    map.setView([20, 0], 2);
  } else {
    const latlngs = points.map(function (p) { return [p.lat, p.lng]; });

    const lastIndex = points.length - 1;

	points.forEach(function (p, i) {
	  let color = '#2563eb';
	  let radius = 7;
	  let label = 'Промежуточный узел';
	
	  if (i === 0) {
		color = '#16a34a';
		radius = 10;
		label = 'Начало маршрута';
	  } else if (i === lastIndex) {
		color = '#dc2626';
		radius = 10;
		label = 'Конец маршрута';
	  }
	
	  const marker = L.circleMarker([p.lat, p.lng], {
		radius: radius,
		color: '#ffffff',
		weight: 2,
		fillColor: color,
		fillOpacity: 1
	  }).addTo(map);
	
	  marker.bindPopup(popupFor(p, label));
	  marker.bindTooltip('#' + p.hop, { permanent: false });
	});

	const legend = L.control({ position: 'bottomright' });
	legend.onAdd = function () {
	  const div = L.DomUtil.create('div', 'legend');
	  div.innerHTML =
		'<div><span class="dot" style="background:#16a34a"></span>Начало</div>' +
		'<div><span class="dot" style="background:#2563eb"></span>Промежуточные</div>' +
		'<div><span class="dot" style="background:#dc2626"></span>Конец</div>';
	  return div;
	};
	legend.addTo(map);

    L.polyline(latlngs, { color: '#e63946', weight: 3 }).addTo(map);
    map.fitBounds(latlngs, { padding: [40, 40], maxZoom: 8 });
  }
</script>
</body>
</html>`

func main() {
	args := os.Args
	if len(args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <hostname>\nПример: geotracer google.com\n", os.Args[0])

		os.Exit(1)
	}

	target := args[1]

	fmt.Printf("Целевой хост: %s\n", target)

	targetIp, err := resolveHost(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка: %s\n", err)

		os.Exit(1)
	}

	fmt.Printf("IP-адрес: %s\n", targetIp)
	fmt.Println("Начинаем трассировку...")

	result, err := traceRoute(targetIp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка трассировки: %s\n", err)
		os.Exit(1)
	}

	if err = enrichWithGeoIP(result); err != nil {
		fmt.Fprintf(os.Stderr, "Предупреждение: не удалось полностью обогатить маршрут геолокацией: %s\n", err)
	}

	for _, hop := range result.Hops {
		printHop(hop)
	}

	printTraceSummary(result)

	mapData := prepareMapData(result, target)
	outputPath := outputFileName(target)

	if err = generateHTML(mapData, outputPath); err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка генерации HTML: %s\n", err)
		os.Exit(1)
	}

	fmt.Printf("HTML отчёт сохранён: %s\n", outputPath)

}

func resolveHost(host string) (string, error) {
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", err
	}

	for _, ip := range ips {
		if ip.To4() != nil {
			return ip.String(), nil
		}
	}

	return "", fmt.Errorf("no IPv4 address found")
}

func traceRoute(targetIP string) (*TraceResult, error) {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	packetConn := conn.IPv4PacketConn()

	traceResult := &TraceResult{
		Target: targetIP,
		Hops:   make([]Hop, 0, maxHops),
	}

	buf := make([]byte, 15000)

	for ttl := 1; ttl <= maxHops; ttl++ {
		if err := packetConn.SetTTL(ttl); err != nil {
			return nil, err
		}

		msg := icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Code: 0,
			Body: &icmp.Echo{
				ID:   1234,
				Seq:  ttl,
				Data: make([]byte, packetSize),
			},
		}

		msgBytes, err := msg.Marshal(nil)
		if err != nil {
			return nil, err
		}

		start := time.Now()

		_, err = packetConn.WriteTo(
			msgBytes,
			nil,
			&net.IPAddr{IP: net.ParseIP(targetIP)},
		)
		if err != nil {
			return nil, err
		}

		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return nil, err
		}

		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
				traceResult.Hops = append(traceResult.Hops, Hop{
					TTL:     ttl,
					Timeout: true,
				})
				continue
			}

			return nil, err
		}

		rtt := time.Since(start)

		ipAddr, ok := addr.(*net.IPAddr)
		if !ok {
			continue
		}

		routerIP := ipAddr.IP.String()

		reply, err := icmp.ParseMessage(1, buf[:n])
		if err != nil {
			return nil, err
		}

		switch reply.Type {
		case ipv4.ICMPTypeTimeExceeded, ipv4.ICMPTypeEchoReply:
			host := reverseLookup(routerIP)

			traceResult.Hops = append(traceResult.Hops, Hop{
				TTL:  ttl,
				IP:   routerIP,
				Host: host,
				RTT:  rtt,
			})

			if routerIP == targetIP {
				return traceResult, nil
			}
		}
	}

	return traceResult, nil
}

func reverseLookup(ip string) string {
	names, err := net.LookupAddr(ip)
	if err != nil || len(names) == 0 {
		return ""
	}

	return strings.TrimSuffix(names[0], ".")
}

func printHop(hop Hop) {
	if hop.Timeout {
		fmt.Printf("Хоп %d  * * * (timeout)\n", hop.TTL)
		return
	}

	location := "unknown"

	if hop.Location != nil {
		if hop.Location.City != "" && hop.Location.Country != "" {
			location = fmt.Sprintf("%s, %s", hop.Location.City, hop.Location.Country)
		} else if hop.Location.City != "" {
			location = hop.Location.City
		} else if hop.Location.Country != "" {
			location = hop.Location.Country
		}
	}

	if hop.Host != "" {
		fmt.Printf("Хоп %d  %-15s (%s) %v → %s\n", hop.TTL, hop.IP, hop.Host, hop.RTT, location)
		return
	}

	fmt.Printf("Хоп %d  %-15s %v → %s\n", hop.TTL, hop.IP, hop.RTT, location)
}

func printTraceSummary(result *TraceResult) {
	geoCount := 0
	timeoutCount := 0

	for _, hop := range result.Hops {
		if hop.Timeout == true {
			timeoutCount++
			continue
		}

		if hop.Location != nil {
			geoCount++
			continue
		}
	}

	fmt.Println("====================================")
	fmt.Printf("Всего хопов: %d\n", len(result.Hops))
	fmt.Printf("С геолокацией: %d\n", geoCount)
	fmt.Printf("Таймаутов: %d\n", timeoutCount)
	fmt.Println("====================================")
}

func lookupGeoIP(ip string) (*Location, error) {
	url := fmt.Sprintf("http://ip-api.com/json/%s", ip)

	resp, err := httpClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("geo ip service returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read geo ip response: %w", err)
	}

	var apiResponse struct {
		Status      string  `json:"status"`
		Query       string  `json:"query"`
		Country     string  `json:"country"`
		CountryCode string  `json:"countryCode"`
		Region      string  `json:"region"`
		City        string  `json:"city"`
		Lat         float64 `json:"lat"`
		Lon         float64 `json:"lon"`
		ISP         string  `json:"isp"`
		Org         string  `json:"org"`
		AS          string  `json:"as"`
	}

	if err = json.Unmarshal(body, &apiResponse); err != nil {
		return nil, fmt.Errorf("decode geo ip response: %w", err)
	}

	if apiResponse.Status != "success" {
		return nil, fmt.Errorf("geo ip service error: %s", apiResponse.Status)
	}

	return &Location{
		IP:          apiResponse.Query,
		Country:     apiResponse.Country,
		CountryCode: apiResponse.CountryCode,
		Region:      apiResponse.Region,
		City:        apiResponse.City,
		Latitude:    apiResponse.Lat,
		Longitude:   apiResponse.Lon,
		ISP:         apiResponse.ISP,
		Org:         apiResponse.Org,
		AS:          apiResponse.AS,
	}, nil
}

func isPrivateIP(ip string) bool {
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}

	return parsedIP.IsPrivate()
}

func enrichWithGeoIP(result *TraceResult) error {
	for i := range result.Hops {
		hop := &result.Hops[i]

		if hop.Timeout == true {
			continue
		}

		parsedIP := net.ParseIP(hop.IP)
		if parsedIP == nil {
			continue
		}

		if isPrivateIP(hop.IP) {
			hop.Location = &Location{
				IP:      hop.IP,
				Country: "Private",
				City:    "Local Network",
			}

			continue
		}

		time.Sleep(100 * time.Millisecond)

		location, err := lookupGeoIP(hop.IP)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Предупреждение: геолокация для %s не получена: %s\n", hop.IP, err)
			continue
		}

		hop.Location = location
	}

	return nil
}

func prepareMapData(result *TraceResult, targetHost string) *MapData {
	points := make([]RoutePoint, 0, len(result.Hops))

	for _, hop := range result.Hops {
		points = append(points, RoutePoint{
			Hop:       hop.TTL,
			IP:        hop.IP,
			Host:      hop.Host,
			Location:  hop.Location,
			RTT:       hop.RTT,
			IsTimeout: hop.Timeout,
		})
	}

	return &MapData{
		Target:      targetHost,
		GeneratedAt: time.Now().Format("2006-01-02 15:04:05"),
		Points:      points,
	}
}

func generateHTML(mapData *MapData, outputPath string) error {
	tmpl, err := template.New("map").Parse(htmlTemplate)
	if err != nil {
		return fmt.Errorf("parse html template: %w", err)
	}

	file, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	defer file.Close()

	if err = tmpl.Execute(file, mapData); err != nil {
		return fmt.Errorf("execute html template: %w", err)
	}

	return nil
}

func outputFileName(target string) string {
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			return r
		}
		return '_'
	}, target)

	return fmt.Sprintf("trace_%s.html", safe)
}
