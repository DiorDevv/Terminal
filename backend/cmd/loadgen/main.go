// Command loadgen writes a synthetic squid access.log in squid's native format,
// shaped like a company's working day: many users, each on their own address
// and logged in by name, mostly HTTPS tunnels, a long tail of domains (a few
// very popular, thousands rarely visited) and some blocked requests. It is
// used to measure how the panel's statistics hold up at company scale
// (scripts/loadtest.sh).
package main

import (
	"bufio"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"time"
)

func main() {
	users := flag.Int("users", 4000, "number of employees")
	perUser := flag.Int("requests", 2500, "requests per employee per day")
	domains := flag.Int("domains", 20000, "number of distinct domains")
	days := flag.Int("days", 1, "working days to generate")
	hours := flag.Int("hours", 9, "working hours per day")
	start := flag.String("start", "", "first day (YYYY-MM-DD, default: today minus days)")
	deniedPct := flag.Float64("denied", 4, "percent of requests that are blocked")
	out := flag.String("out", "access.log", "output file")
	seed := flag.Int64("seed", 1, "random seed (the same seed gives the same log)")
	flag.Parse()

	day := time.Now().Truncate(24*time.Hour).AddDate(0, 0, -*days)
	if *start != "" {
		t, err := time.ParseInLocation("2006-01-02", *start, time.Local)
		if err != nil {
			fmt.Fprintln(os.Stderr, "start:", err)
			os.Exit(2)
		}
		day = t
	}

	rng := rand.New(rand.NewSource(*seed))
	// Popularity follows a power law: a handful of sites take most requests.
	zipf := rand.NewZipf(rng, 1.15, 4, uint64(*domains-1))
	names := make([]string, *domains)
	tlds := []string{"com", "uz", "ru", "net", "org", "io"}
	for i := range names {
		names[i] = fmt.Sprintf("site%05d.%s", i, tlds[i%len(tlds)])
	}
	names[0], names[1], names[2], names[3] = "www.google.com", "www.youtube.com", "web.telegram.org", "www.instagram.com"

	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	w := bufio.NewWriterSize(f, 1<<20)

	perDay := *users * *perUser
	total := 0
	for d := 0; d < *days; d++ {
		begin := day.AddDate(0, 0, d).Add(9 * time.Hour).Unix()
		span := float64(*hours * 3600)
		for n := 0; n < perDay; n++ {
			// Spread evenly over the working day; lines come out in time order.
			ts := float64(begin) + span*float64(n)/float64(perDay)
			u := rng.Intn(*users)
			client := fmt.Sprintf("10.%d.%d.%d", 10+u/62500, (u/250)%250, u%250+1)
			user := fmt.Sprintf("user%04d", u)
			host := names[zipf.Uint64()]
			elapsed := 20 + rng.Intn(800)

			code, status, bytes := "TCP_TUNNEL", 200, 2000+rng.Intn(200000)
			method, url, hier, ctype := "CONNECT", host+":443", "HIER_DIRECT/203.0.113.10", "-"
			switch r := rng.Float64() * 100; {
			case r < *deniedPct:
				code, status, bytes, hier = "TCP_DENIED", 403, 3900, "HIER_NONE/-"
			case r < *deniedPct+15:
				method, url, ctype = "GET", "http://"+host+"/p/"+fmt.Sprint(rng.Intn(1000)), "text/html"
				code = "TCP_MISS"
				if rng.Intn(5) == 0 {
					code = "TCP_MEM_HIT"
				}
			}
			fmt.Fprintf(w, "%.3f %6d %s %s/%d %d %s %s %s %s %s\n",
				ts, elapsed, client, code, status, bytes, method, url, user, hier, ctype)
			total++
		}
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	f.Close()
	fi, _ := os.Stat(*out)
	fmt.Printf("%d lines, %.1f MB, %d users, %d day(s) from %s\n", total, float64(fi.Size())/1e6, *users, *days, day.Format("2006-01-02"))
}
