import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "worker"))

import main  # noqa: E402
import news_scanner  # noqa: E402
import summary_accuracy  # noqa: E402
import text_utils  # noqa: E402
import transcript_providers  # noqa: E402


class AuditOptimizationTests(unittest.TestCase):
    def test_best_keyword_hit_skips_cold_open_teaser_for_substantive_cluster(self):
        segments = [
            (45.0, 4.0, "Later on the show we will talk about the Blazers."),
            (300.0, 5.0, "First up let us break down the Celtics and Knicks."),
            (2500.0, 5.0, "Now onto the Portland Trail Blazers and Deni Avdija."),
            (2515.0, 5.0, "Scoot Henderson and Donovan Clingan have looked great."),
            (2530.0, 5.0, "The Blazers defense has jumped into the top ten."),
        ]
        start, text = text_utils.best_keyword_hit(segments, ["blazers", "deni avdija", "scoot henderson"])
        self.assertEqual(start, 2500)
        self.assertIn("Portland Trail Blazers", text)

    def test_unresolved_proper_names_allows_source_grounded_opposing_star(self):
        source = (
            "Feed type: national\n"
            "Episode title: Could The Trail Blazers Trade For Anthony Davis?\n"
            "Transcript snippet:\n"
            "The hosts debate whether the Portland Trail Blazers should trade for Anthony Davis at Moda Center."
        )
        summary = "The segment discusses whether the Portland Trail Blazers should pursue a trade for Anthony Davis at Moda Center."
        self.assertEqual(summary_accuracy.unresolved_proper_names(summary, source, "national", entity_ids=[]), [])

        fabricated = "The segment discusses whether the Portland Trail Blazers should trade for Nikola Jokic."
        self.assertEqual(
            summary_accuracy.unresolved_proper_names(fabricated, source, "national", entity_ids=[]),
            ["Nikola Jokic"],
        )

    def test_podcast_betting_filter_detects_betting_market_summary(self):
        self.assertTrue(
            main.is_betting_or_fantasy_podcast_output(
                {
                    "topic": "NBA Cup betting markets",
                    "summary": "The segment discusses betting market trends for the NBA Cup knockout round.",
                }
            )
        )
        self.assertFalse(
            main.is_betting_or_fantasy_podcast_output(
                {
                    "topic": "Blazers defense",
                    "summary": "The segment breaks down the Portland Trail Blazers' defensive rating and rotation.",
                }
            )
        )

    def test_transcripts_disabled_through_proxy_does_not_retire_proxy_or_become_transient(self):
        transcript_providers.PROXY_HEALTH_CACHE.clear()
        memory = MagicMock()
        memory.good_proxies.return_value = [{"proxy_url": "http://1.2.3.4:8080", "source": "swiftshadow"}]
        memory.proxy_available.return_value = True
        settings = transcript_providers.TranscriptSettings(
            proxy_enabled=True,
            proxy_sources=["proxylist"],
            proxy_attempts=1,
            proxy_good_attempts=1,
            proxy_good_first_ratio=1.0,
            proxy_ytdlp_enabled=False,
        )

        with patch(
            "transcript_providers.fetch_with_youtube_transcript_api",
            side_effect=[
                transcript_providers.TranscriptError("blocked", "RequestBlocked", transient=True),
                transcript_providers.TranscriptError("disabled", "TranscriptsDisabled", transient=False),
            ],
        ), patch(
            "transcript_providers.fetch_with_ytdlp",
            side_effect=transcript_providers.TranscriptError("signin", "DownloadError", transient=True),
        ), patch(
            "transcript_providers._raw_proxy_list_factory",
            return_value=lambda: "http://9.9.9.9:8080",
        ):
            with self.assertRaises(transcript_providers.TranscriptError) as ctx:
                transcript_providers.fetch_transcript("vid123", settings, log=lambda *a: None, proxy_memory=memory)

        self.assertEqual(ctx.exception.error_type, "TranscriptsDisabled")
        self.assertFalse(ctx.exception.transient)
        memory.record_proxy_failure.assert_not_called()

    def test_all_unhealthy_proxies_raise_no_healthy_proxy_instead_of_reusing_retired(self):
        transcript_providers.PROXY_HEALTH_CACHE.clear()
        memory = MagicMock()
        memory.proxy_available.return_value = False
        settings = transcript_providers.TranscriptSettings(proxy_selection_attempts=3)
        with self.assertRaises(transcript_providers.TranscriptError) as ctx:
            transcript_providers._next_usable_proxy(
                "swiftshadow", lambda: "http://dead.proxy:8080", settings, proxy_memory=memory
            )
        self.assertEqual(ctx.exception.error_type, "NoHealthyProxy")

    def test_news_build_candidate_filters_keywords_before_google_resolution(self):
        now = datetime.now(timezone.utc)
        entry = {
            "title": "Oregon Ducks football recruiting update",
            "summary": "Pac-12 and Big Ten college football news",
            "link": "https://news.google.com/rss/articles/CBMiFake123",
            "published": now.isoformat(),
        }
        spec = {"name": "KOIN Sports", "source_type": "site_search", "source_url": "https://koin.com/sports", "trust": "trusted"}
        config = {"keywords_positive": ["Trail Blazers", "Blazers"], "junk_words": ["betting"], "player_name_keywords": []}
        settings = news_scanner.NewsSettings.from_env("https://web.example", "tok", global_dry_run=True)
        budget = {"used": 0}

        candidate, reason = news_scanner.build_candidate(
            entry, spec, config, settings, cutoff=now.replace(year=now.year - 1), resolve_budget=budget
        )
        self.assertIsNone(candidate)
        self.assertEqual(reason, "no_keyword")
        self.assertEqual(budget["used"], 0)

    def test_socks5_proxy_tokens_supported_when_enabled(self):
        self.assertEqual(
            transcript_providers._proxy_from_raw_list_token(
                "socks5://9.9.9.9:1080", allowed_protocols=["http", "https", "socks5"]
            ),
            "socks5h://9.9.9.9:1080",
        )
        self.assertEqual(
            transcript_providers._proxy_from_raw_list_token(
                "9.9.9.9:1080",
                allowed_protocols=["http", "https", "socks5"],
                default_scheme="socks5",
            ),
            "socks5h://9.9.9.9:1080",
        )
        self.assertEqual(
            transcript_providers._default_scheme_for_proxy_list_url(
                "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt"
            ),
            "socks5",
        )
        self.assertEqual(
            transcript_providers._default_scheme_for_proxy_list_url(
                "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt"
            ),
            "https",
        )

    def test_blocked_direct_ytdlp_nocaptiontrack_falls_through_to_proxies(self):
        transcript_providers.PROXY_HEALTH_CACHE.clear()
        settings = transcript_providers.TranscriptSettings(
            proxy_enabled=True,
            proxy_sources=["proxylist"],
            proxy_attempts=1,
            proxy_reputation_enabled=False,
            proxy_ytdlp_enabled=False,
        )
        expected = transcript_providers.TranscriptResult(
            full_text="Portland Trail Blazers segment",
            segments=[(10.0, 3.0, "Portland Trail Blazers segment")],
            provider="youtube-transcript-api-proxy",
        )

        with patch(
            "transcript_providers.fetch_with_youtube_transcript_api",
            side_effect=[
                transcript_providers.TranscriptError("blocked", "RequestBlocked", transient=True),
                expected,
            ],
        ) as yta_mock, patch(
            "transcript_providers.fetch_with_ytdlp",
            side_effect=transcript_providers.TranscriptError(
                "yt-dlp: no English json3 or vtt caption track found; subtitles=none; automatic_captions=none",
                "NoCaptionTrack",
                transient=False,
            ),
        ), patch(
            "transcript_providers._raw_proxy_list_factory",
            return_value=lambda: "http://5.6.7.8:8080",
        ):
            result = transcript_providers.fetch_transcript("vid999", settings, log=lambda *a: None)

        self.assertEqual(result, expected)
        self.assertEqual(yta_mock.call_count, 2)


if __name__ == "__main__":
    unittest.main()
