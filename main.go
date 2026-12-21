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
<title>Route to {{.Target}}</title>
</head>
<body>
<h1>Route to {{.Target}}</h1>
<p>Generated at: {{.GeneratedAt}}</p>
{{range .Points}}
  {{if .IsTimeout}}
  <p>Hop {{.Hop}}: * * * (timeout)</p>
  {{else if .Location}}
  <p>Hop {{.Hop}}: {{.IP}} — {{.Location.City}}, {{.Location.Country}}</p>
  {{else}}
  <p>Hop {{.Hop}}: {{.IP}} — unknown</p>
  {{end}}
{{end}}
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
