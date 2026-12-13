# Community PQC adoption

Share one live observation by pull request. Participation is optional. Only contribute measurements you have permission to publish. The [latest successful summary](https://github.com/ncsa/pqsee/actions/workflows/community-pqc-adoption.yml?query=is%3Asuccess) summarizes accepted reports.

## Submit a report

1. Follow [Getting Started](../src/getting-started/README.md#share-a-community-pqc-adoption-report-optional) to generate a report. Use ordinary traffic on a network you control. Leave out replays, synthetic tests and overlapping captures.
2. Review the entire `community-pqc-adoption-<id>.csv` in your results folder. A public contribution associates your GitHub account with the location and counts. Even a closed pull request may remain visible. If anything is sensitive, keep the file local.
3. [Fork PQSee](https://github.com/ncsa/pqsee/fork). In your fork, open `community-pqc-adoption/submissions/`, choose **Add file → Upload files**, and add only that CSV with its original name. Commit to a new branch such as `community-report`. Leave out packet captures, logs, screenshots and the rest of the results folder.
4. Run the following command as your regular user. Replace `octocat` with your GitHub username and `community-report` with your branch name.

   ```sh
   pqsee community-pr octocat:community-report
   ```

   PQSee prints the link and opens a prefilled pull request against `ncsa/pqsee:main`. For SSH sessions, add `--print-only` and open the link on your own device. You can also use **Contribute → Open pull request** in your fork. Review the changes before choosing **Create pull request**.
5. The workflow checks the filename, schema, location fields, counts and percentages. The filename uses the first 16 hex digits of the SHA-256 of the CSV with LF line endings. An identical file already present cannot be added twice. GitHub automatically squash-merges a ready pull request only when it adds one valid report to `main`. Drafts stay open. Changes to existing files, code or multiple reports do not qualify. Validation checks the format and arithmetic. It cannot verify the origin of a measurement.

## What the CSV contains

- PQSee version, OS family and elapsed capture time in seconds.
- Approximate city, state or region and two-letter country code for the public internet connection. After capture, PQSee calls [IPinfo](https://ipinfo.io/) over HTTPS with system curl. IPinfo sees the requesting public IP. The report excludes IP addresses, coordinates, organization, timestamps, hostnames and interface names. A VPN or proxy can change the result. Unavailable fields stay blank.
- Aggregate TLS, SSH and X.509 counts by measure. Each percentage divides PQC records by records with an observed algorithm. An empty percentage means the denominator was zero.

The summary pools counts separately for each measure. A single connection can contribute to several measures. Larger captures carry more weight. These voluntary observations cannot establish global adoption rates.

Run `python3 community-pqc-adoption/check.py` at the repository root to reproduce the summary locally.
