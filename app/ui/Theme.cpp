#include "Theme.h"

#include <QApplication>
#include <QFontDatabase>
#include <QWidget>

#include <algorithm>
#include <array>

namespace {

// Apple's system colors (Human Interface Guidelines, 2025), for fills and,
// in their high-contrast variant, for text.
struct ToneColors
{
    QRgb fill;
    QRgb ink;
};

constexpr std::array<ToneColors, 7> Light{{
    {0x8e8e93, 0x6c6c70}, // idle
    {0x0088ff, 0x1e6ef4}, // busy
    {0xcb30e0, 0xb02fc2}, // input
    {0x34c759, 0x008932}, // up
    {0xff8d28, 0xc55300}, // again
    {0xff383c, 0xe9152d}, // failed
    {0xffcc00, 0xa16a00}, // warning
}};

constexpr std::array<ToneColors, 7> Dark{{
    {0x8e8e93, 0xaeaeb2},
    {0x0091ff, 0x5cb8ff},
    {0xdb34f2, 0xea8dff},
    {0x30d158, 0x4ad968},
    {0xff9230, 0xffa056},
    {0xff4245, 0xff6165},
    {0xffd600, 0xfedf43},
}};

const ToneColors &colorsOf(Theme::Tone tone, bool dark)
{
    return (dark ? Dark : Light)[std::size_t(tone)];
}

QColor rgba(QRgb rgb, qreal alpha)
{
    QColor c(rgb);
    c.setAlphaF(float(alpha));
    return c;
}

// Pairs that read well with white letters, in both themes; none is a
// state's own color.
constexpr std::array<std::pair<QRgb, QRgb>, 10> Identities{{
    {0x5856d6, 0x32ade6}, // indigo, sky
    {0xff9f0a, 0xff375f}, // orange, pink
    {0x30b0c7, 0x34c7a0}, // teal, mint
    {0xaf52de, 0x5e5ce6}, // purple, indigo
    {0xa2845e, 0xe3b341}, // brown, gold
    {0x64d2ff, 0x0a84ff}, // cyan, blue
    {0xff6482, 0xbf5af2}, // rose, violet
    {0x2bb673, 0x1e8fc6}, // green, ocean
    {0xff7a45, 0xffb340}, // tangerine, amber
    {0x6e7bff, 0xd16bff}, // periwinkle, orchid
}};

} // namespace

bool Theme::isDark(const QWidget *widget)
{
    const QPalette palette = widget ? widget->palette() : QApplication::palette();
    return palette.color(QPalette::Window).lightness() < 128;
}

const Theme::Surfaces &Theme::surfaces(bool dark)
{
    static const Surfaces light{
        QColor(0xffffff), QColor(0xf5f5f7), QColor(0xffffff), QColor(0xf0f0f3), rgba(0x000000, 0.09),
        QColor(0x1d1d1f), QColor(0x6e6e73), QColor(0x8e8e93), QColor(0x007aff), rgba(0x000000, 0.045),
        rgba(0x007aff, 0.13),
    };
    static const Surfaces darkOnes{
        QColor(0x1f1f22), QColor(0x18181b), QColor(0x2a2a2e), QColor(0x252528), rgba(0xffffff, 0.09),
        QColor(0xf5f5f7), QColor(0xa1a1a6), QColor(0x7c7c82), QColor(0x0a84ff), rgba(0xffffff, 0.06),
        rgba(0x0a84ff, 0.24),
    };
    return dark ? darkOnes : light;
}

QPalette Theme::palette(bool dark)
{
    const Surfaces &s = surfaces(dark);
    // the shades Fusion draws its edges with, worked out from these two
    QPalette p(s.card, s.window);
    const auto set = [&p](QPalette::ColorRole role, const QColor &color, const QColor &disabled) {
        p.setColor(QPalette::Active, role, color);
        p.setColor(QPalette::Inactive, role, color);
        p.setColor(QPalette::Disabled, role, disabled);
    };
    set(QPalette::Window, s.window, s.window);
    set(QPalette::WindowText, s.text, s.text3);
    set(QPalette::Base, s.card, s.window);
    set(QPalette::AlternateBase, s.sunken, s.sunken);
    set(QPalette::Text, s.text, s.text3);
    set(QPalette::PlaceholderText, s.text3, s.text3);
    set(QPalette::Button, s.card, s.window);
    set(QPalette::ButtonText, s.text, s.text3);
    set(QPalette::Highlight, s.accent, s.sunken);
    set(QPalette::HighlightedText, QColor(Qt::white), s.text3);
    set(QPalette::ToolTipBase, s.card, s.card);
    set(QPalette::ToolTipText, s.text, s.text);
    set(QPalette::Link, s.accent, s.text3);
    set(QPalette::LinkVisited, s.accent, s.text3);
    return p;
}

QColor Theme::fill(Tone tone, bool dark)
{
    return QColor(colorsOf(tone, dark).fill);
}

QColor Theme::ink(Tone tone, bool dark)
{
    return QColor(colorsOf(tone, dark).ink);
}

QColor Theme::tint(Tone tone, bool dark)
{
    return rgba(colorsOf(tone, dark).fill, dark ? 0.22 : 0.14);
}

std::pair<QColor, QColor> Theme::identity(const QString &key)
{
    // FNV-1a: the same every run, unlike qHash
    quint32 hash = 2166136261u;
    for (const QChar c : key) {
        hash ^= c.unicode();
        hash *= 16777619u;
    }
    const auto &[a, b] = Identities[hash % Identities.size()];
    return {QColor(a), QColor(b)};
}

QString Theme::initials(const QString &name, const QStringList &names)
{
    // only words with a letter or a digit: "&" or "-" stand for nothing
    const auto wordsOf = [](const QString &text) {
        QStringList words;
        for (const QString &w : text.split(u' ', Qt::SkipEmptyParts)) {
            QString kept;
            for (const QChar c : w) {
                if (c.isLetterOrNumber())
                    kept += c;
            }
            if (!kept.isEmpty())
                words.append(kept);
        }
        return words;
    };
    QStringList words = wordsOf(name);
    // "Acme North" and "Acme South": "Acme" tells them apart from nothing
    if (words.size() > 1 && names.size() > 1) {
        const QString first = words.first();
        const bool shared = std::all_of(names.begin(), names.end(), [&](const QString &n) {
            const QStringList w = wordsOf(n);
            return !w.isEmpty() && w.first().compare(first, Qt::CaseInsensitive) == 0;
        });
        if (shared)
            words.removeFirst();
    }
    QString letters;
    if (words.size() >= 2)
        letters = QString(words[0].front()) + words[1].front();
    else if (!words.isEmpty())
        letters = words.first().left(2);
    return letters.toUpper();
}

QFont Theme::font(qreal scale, int weight)
{
    QFont f = QApplication::font();
    if (scale != 1.0) {
        if (f.pointSizeF() > 0)
            f.setPointSizeF(f.pointSizeF() * scale);
        else
            f.setPixelSize(qRound(f.pixelSize() * scale));
    }
    f.setWeight(QFont::Weight(weight));
    return f;
}

QFont Theme::mono(qreal scale, int weight)
{
    QFont f = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    const QFont base = QApplication::font();
    if (base.pointSizeF() > 0)
        f.setPointSizeF(base.pointSizeF() * scale * 0.95);
    f.setWeight(QFont::Weight(weight));
    return f;
}
