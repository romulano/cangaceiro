package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func main() {
	var (
		interval = flag.Duration("i", 1*time.Millisecond, "intervalo entre varreduras")
		dur      = flag.Duration("t", 0, "duração total (0 = infinito até Ctrl-C)")
		filter   = flag.String("grep", "", "regex: só mostra cmdlines que casam")
		exclude  = flag.String("v", "", "regex: esconde cmdlines que casam")
		showUID  = flag.Bool("u", true, "mostra o UID dono do processo")
	)
	flag.Usage = usage
	flag.Parse()

	var reInc, reExc *regexp.Regexp
	if *filter != "" {
		reInc = regexp.MustCompile("(?i)" + *filter)
	}
	if *exclude != "" {
		reExc = regexp.MustCompile("(?i)" + *exclude)
	}

	seen := map[int]string{}
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()

	start := time.Now()
	fmt.Fprintf(os.Stderr, "pspy: varrendo /proc a cada %v%s\n", *interval,
		func() string {
			if *dur > 0 {
				return fmt.Sprintf(", por %v", *dur)
			}
			return ""
		}())

	for {
		if *dur > 0 && time.Since(start) > *dur {
			break
		}
		pids, err := os.ReadDir("/proc")
		if err != nil {
			time.Sleep(*interval)
			continue
		}
		for _, e := range pids {
			pid, err := strconv.Atoi(e.Name())
			if err != nil {
				continue
			}
			cl := cmdline(pid)
			if cl == "" {
				continue
			}
			if prev, ok := seen[pid]; ok && prev == cl {
				continue
			}
			seen[pid] = cl
			if reInc != nil && !reInc.MatchString(cl) {
				continue
			}
			if reExc != nil && reExc.MatchString(cl) {
				continue
			}
			ts := time.Now().Format("15:04:05.000")
			if *showUID {
				fmt.Fprintf(out, "%s uid=%-6s pid=%-7d %s\n", ts, uidOf(pid), pid, cl)
			} else {
				fmt.Fprintf(out, "%s pid=%-7d %s\n", ts, pid, cl)
			}
			out.Flush()
		}
		if len(seen) > 65536 {
			for pid := range seen {
				if cmdline(pid) == "" {
					delete(seen, pid)
				}
			}
		}
		time.Sleep(*interval)
	}
}

func cmdline(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil || len(b) == 0 {
		return ""
	}
	parts := strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	return strings.Join(parts, " ")
}

func uidOf(pid int) string {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return "?"
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "Uid:") {
			fs := strings.Fields(sc.Text())
			if len(fs) >= 2 {
				return fs[1]
			}
		}
	}
	return "?"
}

var _ = sort.Ints

func usage() {
	fmt.Fprint(os.Stderr, `pspy — monitor de processos sem root (varredura de /proc)

USO
  pspy [-i 1ms] [-t 3m] [-grep REGEX] [-v REGEX] [-u]

EXEMPLOS
  pspy -t 3m                                   # tudo por 3 minutos
  pspy -grep 'mc |aws |cron|\.sh|minio|s3'     # só o que parece cron/sync
  pspy -v 'pspy|/proc'                          # esconde ruído próprio
`)
}
