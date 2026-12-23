package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/fatih/color"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Hop — один узел на маршруте.
type Hop struct {
	TTL      int           // номер прыжка
	IP       string        // IP-адрес маршрутизатора
	Host     string        // имя хоста (reverse DNS)
	RTT      time.Duration // время отклика
	Timeout  bool          // флаг таймаута
	Location *Location     // геолокация; nil для таймаутов и при ошибке API
}

// TraceResult — результат всей трассировки.
type TraceResult struct {
	Target string // целевой IP-адрес
	Hops   []Hop  // срез всех прыжков
}

// Location — нормализованная модель геолокации.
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

// RoutePoint — точка маршрута для HTML-шаблона.
type RoutePoint struct {
	Hop       int
	IP        string
	Host      string
	Location  *Location
	RTT       time.Duration
	IsTimeout bool
}

// MapData — данные, которые подставляются в HTML-шаблон.
type MapData struct {
	Target      string
	GeneratedAt string
	Points      []RoutePoint
}

const (
	maxHops    = 30              // максимальное число прыжков
	timeout    = 3 * time.Second // таймаут ожидания ответа на один хоп
	packetSize = 52              // размер полезной нагрузки ICMP Echo
)

// httpClient — HTTP-клиент с таймаутом, чтобы запрос к GeoIP API не зависал.
var httpClient = &http.Client{Timeout: 10 * time.Second}

// verboseMode — режим подробного вывода (задаётся флагом -verbose).
// Глобальная переменная позволяет не менять сигнатуры функций из ТЗ.
var verboseMode = true

// htmlTemplate — HTML-шаблон с интерактивной картой Leaflet.js.
// Ветвление по IsTimeout и Location защищает от обращения к полям nil-указателя.
// Записи вида {{.IP | html}} внутри JS-строк экранируют данные (например, rDNS-имя),
// чтобы они не превращались в HTML-разметку во всплывающем окне.
const htmlTemplate = `<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>GeoTracer — Route to {{.Target}}</title>
    <link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"
          integrity="sha256-p4NxAoJBhIIN+hmNHrzRCf9tD/miZyoHS5obTRR9BMY="
          crossorigin="" />
    <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"
            integrity="sha256-20nQCchB9co0qIjJZRGuk2/Z9VM+kNiyxNV1lvTlZBo="
            crossorigin=""></script>
    <script src="https://cdn.jsdelivr.net/npm/topojson-client@3.1.0/dist/topojson-client.min.js"
            integrity="sha384-Ukv1p/xTma6P4/2bY5KzWBw+ydSpXmhCMtyciIQVDJ1RmOxtCYNMF1uXT9T63H67"
            crossorigin=""></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }

        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, sans-serif;
            background: #0f172a;
            color: #e2e8f0;
            height: 100vh;
            display: flex;
            flex-direction: column;
        }

        .header {
            background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
            border-bottom: 1px solid #334155;
            padding: 16px 24px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-shrink: 0;
        }

        .header-left {
            display: flex;
            align-items: center;
            gap: 16px;
        }

        .header h1 {
            font-size: 20px;
            font-weight: 700;
            background: linear-gradient(135deg, #38bdf8, #818cf8);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }

        .header-target {
            font-size: 14px;
            color: #94a3b8;
        }

        .header-target strong {
            color: #f1f5f9;
        }

        .stats {
            display: flex;
            gap: 24px;
            font-size: 13px;
            color: #94a3b8;
        }

        .stat-value {
            color: #38bdf8;
            font-weight: 600;
        }

        .container {
            display: flex;
            flex: 1;
            overflow: hidden;
        }

        #map {
            background: #0c182b;
            flex: 1;
            z-index: 1;
        }

        .sidebar {
            width: 380px;
            background: #1e293b;
            border-left: 1px solid #334155;
            overflow-y: auto;
            flex-shrink: 0;
        }

        .sidebar-header {
            padding: 16px 20px;
            border-bottom: 1px solid #334155;
            font-size: 14px;
            font-weight: 600;
            color: #94a3b8;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            position: sticky;
            top: 0;
            background: #1e293b;
            z-index: 2;
        }

        .hop-card {
            padding: 14px 20px;
            border-bottom: 1px solid rgba(51, 65, 85, 0.5);
            transition: background 0.15s;
            cursor: pointer;
        }

        .hop-card:hover {
            background: rgba(56, 189, 248, 0.05);
        }

        .hop-card.timeout {
            opacity: 0.45;
        }

        .hop-top {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 6px;
        }

        .hop-number {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 28px;
            height: 28px;
            border-radius: 50%;
            background: linear-gradient(135deg, #38bdf8, #818cf8);
            color: #0f172a;
            font-size: 12px;
            font-weight: 700;
            flex-shrink: 0;
        }

        .hop-number.timeout-badge {
            background: #475569;
            color: #94a3b8;
        }

        .hop-ip {
            font-family: 'SF Mono', 'Fira Code', 'Cascadia Code', monospace;
            font-size: 13px;
            color: #e2e8f0;
            margin-left: 12px;
            flex: 1;
        }

        .hop-rtt {
            font-size: 12px;
            color: #38bdf8;
            font-weight: 500;
            white-space: nowrap;
        }

        .hop-rtt.slow { color: #fbbf24; }
        .hop-rtt.very-slow { color: #f87171; }

        .hop-details {
            margin-left: 40px;
            font-size: 12px;
            color: #64748b;
            line-height: 1.6;
        }

        .hop-details .location {
            color: #94a3b8;
        }

        .hop-details .host {
            font-family: 'SF Mono', 'Fira Code', monospace;
            color: #64748b;
            font-size: 11px;
            word-break: break-all;
        }

        .hop-details .isp {
            color: #64748b;
            font-style: italic;
        }

        .leaflet-popup-content-wrapper {
            background: #1e293b;
            color: #e2e8f0;
            border-radius: 10px;
            border: 1px solid #334155;
            box-shadow: 0 10px 25px rgba(0, 0, 0, 0.4);
        }

        .leaflet-popup-tip { background: #1e293b; }

        .leaflet-popup-content {
            margin: 14px 16px;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            font-size: 13px;
            line-height: 1.6;
        }

        .popup-hop {
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            color: #38bdf8;
            font-weight: 600;
            margin-bottom: 4px;
        }

        .popup-ip {
            font-family: 'SF Mono', monospace;
            font-size: 14px;
            font-weight: 600;
            margin-bottom: 8px;
        }

        .popup-field {
            color: #94a3b8;
        }

        .popup-field strong {
            color: #e2e8f0;
        }

        @media (max-width: 768px) {
            .container { flex-direction: column; }
            .sidebar { width: 100%; height: 40vh; border-left: none; border-top: 1px solid #334155; }
            #map { height: 60vh; }
            .stats { display: none; }
        }
    </style>
</head>
<body>
    <div class="header">
        <div class="header-left">
            <h1>GeoTracer</h1>
            <span class="header-target">Route to <strong>{{.Target}}</strong></span>
        </div>
        <div class="stats">
            <span>Generated: <span class="stat-value">{{.GeneratedAt}}</span></span>
            <span id="stats-hops"></span>
            <span id="stats-geo"></span>
            <span id="stats-timeout"></span>
        </div>
    </div>

    <div class="container">
        <div id="map"></div>
        <div class="sidebar">
            <div class="sidebar-header">Route hops</div>
            {{range .Points}}
            <div class="hop-card{{if .IsTimeout}} timeout{{end}}"
                 {{if .Location}}onclick="flyTo({{.Location.Latitude}}, {{.Location.Longitude}}, {{.Hop}})"{{end}}>
                <div class="hop-top">
                    <div style="display:flex;align-items:center;flex:1;min-width:0">
                        <span class="hop-number{{if .IsTimeout}} timeout-badge{{end}}">{{if .IsTimeout}}*{{else}}{{.Hop}}{{end}}</span>
                        <span class="hop-ip">{{if .IsTimeout}}* * *{{else}}{{.IP}}{{end}}</span>
                    </div>
                    {{if not .IsTimeout}}
                    <span class="hop-rtt" data-rtt="{{.RTT}}">{{.RTT}}</span>
                    {{end}}
                </div>
                {{if not .IsTimeout}}
                <div class="hop-details">
                    {{if .Location}}
                    <div class="location">{{.Location.City}}, {{.Location.Country}}</div>
                    {{end}}
                    {{if .Host}}
                    <div class="host">{{.Host}}</div>
                    {{end}}
                    {{if .Location}}{{if .Location.ISP}}
                    <div class="isp">{{.Location.ISP}}</div>
                    {{end}}{{end}}
                </div>
                {{end}}
            </div>
            {{end}}
        </div>
    </div>

    <script>
        var map = L.map('map', {
            zoomControl: true,
            attributionControl: false,
            minZoom: 0,
            maxZoom: 10,
            zoomSnap: 0.25
        }).setView([30, 10], 3);

        // Контур стран грузится одним файлом и работает из локального HTML без API-ключа.
        var attribution = L.control.attribution({prefix: false, position: 'bottomright'})
            .addAttribution('<a href="https://www.naturalearthdata.com/">Natural Earth</a>')
            .addTo(map);
        fetch('https://cdn.jsdelivr.net/npm/world-atlas@2.0.2/countries-110m.json')
            .then(function(response) {
                if (!response.ok) throw new Error('Map unavailable');
                return response.json();
            })
            .then(function(world) {
                var countries = topojson.feature(world, world.objects.countries);
                // Разворачиваем кольца, пересекающие линию перемены дат (например, восток России).
                countries.features.forEach(function(country) {
                    var shape = country.geometry;
                    if (shape.type !== 'MultiPolygon' || country.id === '010') return;
                    shape.coordinates.forEach(function(polygon) {
                        polygon.forEach(function(ring) {
                            for (var i = 1; i < ring.length; i++) {
                                var delta = ring[i][0] - ring[i - 1][0];
                                if (Math.abs(delta) > 180) ring[i][0] -= Math.sign(delta) * 360;
                            }
                        });
                    });
                });
                L.geoJSON(countries, {
                    style: {color: '#4a6681', weight: 0.8, fillColor: '#243b55', fillOpacity: 1},
                    onEachFeature: function(feature, layer) {
                        var label = document.createElement('span');
                        label.textContent = feature.properties.name;
                        layer.bindTooltip(label, {sticky: true});
                    }
                }).addTo(map).bringToBack();
            })
            .catch(function() {
                attribution.addAttribution('Не удалось загрузить границы стран. Проверьте подключение к интернету.');
            });

        var coords = [];
        var markers = [];
        var totalHops = 0, geoHops = 0, timeoutHops = 0;

        {{range .Points}}
        totalHops++;
        {{if .IsTimeout}}
        timeoutHops++;
        {{else}}
        {{if .Location}}
        (function() {
            var lat = {{.Location.Latitude}};
            var lng = {{.Location.Longitude}};
            // Заглушки частных адресов имеют координаты 0,0 — на карту их не наносим.
            if (lat === 0 && lng === 0) return;
            geoHops++;
            coords.push([lat, lng]);

            var icon = L.divIcon({
                html: '<div style="background:linear-gradient(135deg,#38bdf8,#818cf8);color:#0f172a;width:24px;height:24px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:700;box-shadow:0 2px 8px rgba(56,189,248,0.4)">{{.Hop}}</div>',
                className: '',
                iconSize: [24, 24],
                iconAnchor: [12, 12]
            });

            var marker = L.marker([lat, lng], {icon: icon}).addTo(map);
            marker.bindPopup(
                '<div class="popup-hop">Hop {{.Hop}}</div>' +
                '<div class="popup-ip">{{.IP | html}}</div>' +
                '<div class="popup-field"><strong>{{.Location.City | html}}</strong>, {{.Location.Country | html}}</div>' +
                {{if .Host}}'<div class="popup-field">Host: {{.Host | html}}</div>' +{{end}}
                {{if .Location.ISP}}'<div class="popup-field">ISP: {{.Location.ISP | html}}</div>' +{{end}}
                '<div class="popup-field">RTT: {{.RTT}}</div>' +
                '<div class="popup-field">Coords: ' + lat.toFixed(4) + ', ' + lng.toFixed(4) + '</div>'
            );
            markers.push({hop: {{.Hop}}, marker: marker, lat: lat, lng: lng});
        })();
        {{end}}
        {{end}}
        {{end}}

        // Линия маршрута с плавным градиентом цвета от первой точки к последней.
        if (coords.length > 1) {
            for (var i = 0; i < coords.length - 1; i++) {
                var progress = i / Math.max(coords.length - 1, 1);
                var r = Math.round(56 + progress * (129 - 56));
                var g = Math.round(189 + progress * (140 - 189));
                var b = Math.round(248 + progress * (248 - 248));
                var color = 'rgb(' + r + ',' + g + ',' + b + ')';

                L.polyline([coords[i], coords[i + 1]], {
                    color: color,
                    weight: 2.5,
                    opacity: 0.8,
                    dashArray: '8, 6'
                }).addTo(map);
            }

            map.fitBounds(coords, {padding: [36, 36], maxZoom: 7});
        } else if (coords.length === 1) {
            map.setView(coords[0], 6);
        }

        document.getElementById('stats-hops').innerHTML =
            'Hops: <span class="stat-value">' + totalHops + '</span>';
        document.getElementById('stats-geo').innerHTML =
            'Geolocated: <span class="stat-value">' + geoHops + '</span>';
        document.getElementById('stats-timeout').innerHTML =
            'Timeouts: <span class="stat-value">' + timeoutHops + '</span>';

        // Клик по карточке хопа: плавный перелёт к маркеру и открытие попапа.
        function flyTo(lat, lng, hop) {
            map.flyTo([lat, lng], 6, {duration: 0.8});
            markers.forEach(function(m) {
                if (m.hop === hop) m.marker.openPopup();
            });
        }

        // Подсветка медленных хопов по RTT.
        document.querySelectorAll('.hop-rtt').forEach(function(el) {
            var text = el.textContent;
            var ms = parseFloat(text);
            if (isNaN(ms) && text.indexOf('ms') !== -1) {
                ms = parseFloat(text.replace('ms', ''));
            }
            if (ms > 200) el.classList.add('very-slow');
            else if (ms > 100) el.classList.add('slow');
        });
    </script>
</body>
</html>`

// logInfo — информационное сообщение (голубой). Показывается всегда.
func logInfo(format string, a ...any) {
	color.Cyan(format, a...)
}

// logVerbose — информационное сообщение, только при -verbose=true.
func logVerbose(format string, a ...any) {
	if verboseMode {
		color.Cyan(format, a...)
	}
}

// logSuccess — сообщение об успехе (зелёный).
func logSuccess(format string, a ...any) {
	color.Green(format, a...)
}

// logWarn — предупреждение (жёлтый, stderr), только при -verbose=true.
func logWarn(format string, a ...any) {
	if verboseMode {
		color.New(color.FgYellow).Fprintf(os.Stderr, format+"\n", a...)
	}
}

// logError — ошибка (красный, stderr). Показывается всегда.
func logError(format string, a ...any) {
	color.New(color.FgRed).Fprintf(os.Stderr, format+"\n", a...)
}

// printHelp выводит описание программы, флаги и примеры использования.
func printHelp() {
	title := color.New(color.FgCyan, color.Bold)
	section := color.New(color.FgYellow, color.Bold)

	title.Println("GeoTracer - Визуализация маршрута сетевых пакетов")
	fmt.Println()

	section.Println("Использование:")
	fmt.Println("  geotracer [флаги] <hostname>")
	fmt.Println()

	section.Println("Флаги:")
	fmt.Println("  -output string     Путь для HTML (по умолчанию: trace_<hostname>.html)")
	fmt.Println("  -verbose           Детальный прогресс (по умолчанию: true)")
	fmt.Println("  -help              Показать справку")
	fmt.Println()

	section.Println("Примеры:")
	fmt.Println("  geotracer google.com")
	fmt.Println("  geotracer -output my_trace.html github.com")
}

func main() {
	// Флаги возвращают указатели, поэтому ниже значения разыменовываются (*output и т.д.).
	output := flag.String("output", "", "path to HTML file")
	verbose := flag.Bool("verbose", true, "show detailed progress")
	help := flag.Bool("help", false, "show help")

	// Своя справка вместо стандартной (например, при неизвестном флаге).
	flag.Usage = printHelp
	flag.Parse()

	if *help {
		printHelp()
		return
	}

	verboseMode = *verbose

	target := flag.Arg(0)
	if target == "" {
		logError("Ошибка: не указан целевой хост")
		fmt.Println()
		printHelp()
		os.Exit(1)
	}

	// Путь к HTML: значение флага или trace_<host>.html по умолчанию.
	outputPath := *output
	if outputPath == "" {
		outputPath = outputFileName(target)
	}

	logInfo("Целевой хост: %s", target)

	targetIP, err := resolveHost(target)
	if err != nil {
		logError("Ошибка: %s", err)
		os.Exit(1)
	}

	logVerbose("IP-адрес: %s", targetIP)
	logInfo("Начинаем трассировку...")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	signChan := make(chan os.Signal, 1)
	signal.Notify(signChan, os.Interrupt)
	defer signal.Stop(signChan)

	go func() {
		select {
		case <-signChan:
			color.Yellow("\nПолучен сигнал прерывания, останавливаемся...")
			signal.Stop(signChan)
			cancel()
		case <-ctx.Done():
		}
	}()

	interrupted := false

	result, err := traceRoute(ctx, targetIP)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			logError("Ошибка трассировки: %s", err)
			os.Exit(1)
		}

		interrupted = true
	}

	if err = enrichWithGeoIP(ctx, result); err != nil {
		if errors.Is(err, context.Canceled) {
			interrupted = true
		} else {
			logWarn("Предупреждение: не удалось полностью обогатить маршрут геолокацией: %s", err)
		}
	}

	// Построчный вывод хопов и сводка — только в подробном режиме.
	if verboseMode {
		for _, hop := range result.Hops {
			printHop(hop)
		}

		printTraceSummary(result)
	}

	n := len(result.Hops)
	if interrupted {
		color.Yellow("Трассировка прервана: собрано %d %s", n, hopsWord(n))
	} else {
		logSuccess("Трассировка завершена: найдено %d прыжков", len(result.Hops))
	}

	mapData := prepareMapData(result, target)

	if err = generateHTML(mapData, outputPath); err != nil {
		logError("Ошибка генерации HTML: %s", err)
		os.Exit(1)
	}

	if interrupted {
		logSuccess("HTML отчёт сохранён (частичный): %s", outputPath)
	} else {
		logSuccess("HTML отчёт сохранён: %s", outputPath)
	}
}

// resolveHost возвращает первый IPv4-адрес для имени хоста или IP.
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

func traceRoute(ctx context.Context, targetIP string) (*TraceResult, error) {
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	packetConn := conn.IPv4PacketConn()

	traceResult := &TraceResult{
		Target: targetIP,
		Hops:   make([]Hop, 0, maxHops),
	}

	buf := make([]byte, 15000)

	for ttl := 1; ttl <= maxHops; ttl++ {
		select {
		case <-ctx.Done():
			return traceResult, ctx.Err()
		default:
		}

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
			if ctx.Err() != nil {
				return traceResult, ctx.Err()
			}

			return nil, err
		}

		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return nil, err
		}

		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return traceResult, ctx.Err()
			}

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

// hopsWord возвращает правильную форму слова "хоп" для числа n.
func hopsWord(n int) string {
	if n%100 >= 11 && n%100 <= 14 {
		return "хопов"
	}
	switch n % 10 {
	case 1:
		return "хоп"
	case 2, 3, 4:
		return "хопа"
	}
	return "хопов"
}

// reverseLookup возвращает имя хоста по IP (reverse DNS) или пустую строку.
func reverseLookup(ip string) string {
	names, err := net.LookupAddr(ip)
	if err != nil || len(names) == 0 {
		return ""
	}

	return strings.TrimSuffix(names[0], ".")
}

// printHop печатает один хоп; таймауты выделяются жёлтым цветом.
func printHop(hop Hop) {
	if hop.Timeout {
		color.Yellow("Хоп %d  * * * (timeout)", hop.TTL)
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

// printTraceSummary печатает итоговую статистику трассировки.
func printTraceSummary(result *TraceResult) {
	geoCount := 0
	timeoutCount := 0

	for _, hop := range result.Hops {
		if hop.Timeout {
			timeoutCount++
			continue
		}

		if hop.Location != nil {
			geoCount++
		}
	}

	fmt.Println("====================================")
	fmt.Printf("Всего хопов: %d\n", len(result.Hops))
	fmt.Printf("С геолокацией: %d\n", geoCount)
	fmt.Printf("Таймаутов: %d\n", timeoutCount)
	fmt.Println("====================================")
}

// lookupGeoIP запрашивает геолокацию IP у ip-api.com и маппит ответ в Location.
func lookupGeoIP(ctx context.Context, ip string) (*Location, error) {
	url := fmt.Sprintf("http://ip-api.com/json/%s", ip)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := httpClient.Do(req)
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

// isPrivateIP проверяет принадлежность IP к частным диапазонам (RFC 1918 / RFC 4193).
func isPrivateIP(ip string) bool {
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}

	return parsedIP.IsPrivate()
}

// sleepCtx — пауза, которую можно прервать отменой контекста.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// enrichWithGeoIP добавляет геолокацию к каждому хопу.
// Ошибки отдельных запросов не прерывают процесс: Location остаётся nil.
func enrichWithGeoIP(ctx context.Context, result *TraceResult) error {
	for i := range result.Hops {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		hop := &result.Hops[i]

		if hop.Timeout {
			continue
		}

		if net.ParseIP(hop.IP) == nil {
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

		if err := sleepCtx(ctx, 100*time.Millisecond); err != nil {
			return err
		}

		location, err := lookupGeoIP(ctx, hop.IP)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}

			logWarn("Предупреждение: геолокация для %s не получена: %s", hop.IP, err)
			continue
		}

		hop.Location = location
	}

	return nil
}

// prepareMapData преобразует TraceResult в данные для HTML-шаблона.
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

// generateHTML подставляет данные в шаблон и сохраняет HTML-файл.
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

// outputFileName формирует имя файла trace_<host>.html.
// Недопустимые символы заменяются на "_", чтобы хост из аргументов не мог
// изменить путь записи (например, "../x").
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
