# Always-on read benchmark

Times the MCP reads of one synthetic ChatGPT source on the built server in its
enclave profile, with stream reads on, and reports the server's memory. The
fake Gateway and storage run in a process of their own, so their memory is not
the server's. Offline; all data and keys are made up.

```sh
npm run build
node scripts/hosted-reads-bench/run.mjs --mb 5    # from 10 up, also --max-source-mb
```

`--mb` is the encrypted size of the source in millions of bytes, in rows of
about 2.2 KB. Other options:

- `--max-source-mb 60` raises the size limit, in MiB (default 10 MB). Without it
  the calls on a larger source report the refusal instead.
- `--wait-ms` is how long one call waits for a load (default 20000). A call
  that is told the data is still loading is asked again; `firstAnswerMs` is then
  the first answer and `ms` the whole wait.
- `NODE_OPTIONS=--max-old-space-size=512` applies to the server. A server that
  ran out of memory is reported as `failed`, with its exit code and signal.

It prints JSON: one server started fresh for a cold list, then a warm read, a
search for a word in the last row, and three reads at once; and another one for
a cold read. `peakRssBytes` is the server process's own peak.
`cgroupPeakBytes` is the container's, null outside one, and counts everything
in that container. To keep the remote out of it, start the remote elsewhere and
pass the line it prints, with a `url` the container can reach:

```sh
node --import tsx packages/server/src/localdb/bench/hosted-reads-remote.workload.ts \
  --mb 25 --host 0.0.0.0 --port 9000
node scripts/hosted-reads-bench/run.mjs --remote '{"url":"http://10.0.0.2:9000",...}'
```

The remote needs the repository's dev dependencies. The server and `run.mjs`
need only the built packages and their dependencies.
