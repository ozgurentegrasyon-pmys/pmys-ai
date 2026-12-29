from unittest import TestCase

from client.services.package_simulation import build_local_package_analysis


class PackageLocaleTests(TestCase):
    def analyze(self, lines, action="remove"):
        text = "--- DEPENDS ---\nbash\n" + lines
        text += "\n--- RDEPENDS ---\nbash\nReverse Depends:\n  program\n  program:amd64\n  |other\n"
        return build_local_package_analysis("bash", text, action)

    def test_pardus_turkish_and_english_reports_match(self):
        turkish = self.analyze(
            "  ÖnBağımlılıklar: libc6\n  ÖnBağımlılıklar: libtinfo6\n"
            "  Bağımlılıklar: base-files\n  Bağımlılıklar: debianutils\n"
            "  Tavsiye ettikleri: bash-completion\n  Önerdikleri: bash-doc"
        )
        english = self.analyze(
            "  PreDepends: libc6\n  PreDepends: libtinfo6\n"
            "  Depends: base-files\n  Depends: debianutils\n"
            "  Recommends: bash-completion\n  Suggests: bash-doc"
        )
        self.assertEqual(turkish, english)
        self.assertEqual(turkish["dependency_count"], 4)
        self.assertEqual(turkish["reverse_dependency_count"], 2)

    def test_architecture_and_virtual_package_alternatives(self):
        data = self.analyze(
            " |Bağımlılıklar: posta:any\n  Bağımlılıklar: <sanal-posta>\n"
            "  Depends: posta:amd64\n  Ön Bağımlılıklar: temel\n  Pre-Depends: temel"
        )
        self.assertEqual(data["dependency_count"], 3)

    def test_unrelated_lines_do_not_count_as_packages(self):
        data = self.analyze(
            "  Önerdikleri: a\n  Çakışmalar: b\n  Depends: yanlış ad\n  Depends: geçersiz\n"
            "  Bağımlılıklar: !hata\n  ÖnBağımlılıklar: \n  Depends: pkg_bad\n  Bağımlılıklar: paket"
        )
        self.assertEqual(data["dependency_count"], 1)

    def test_installation_uses_the_same_dependency_threshold_in_both_locales(self):
        def assess(label):
            rows = "\n".join(f"  {label}: paket-{i}" for i in range(20))
            return build_local_package_analysis(
                "deneme", "--- DEPENDS ---\ndeneme\n" + rows, "install"
            )

        self.assertEqual(assess("Bağımlılıklar"), assess("Depends"))
        self.assertEqual(assess("Bağımlılıklar")["risk_score"], 3)
