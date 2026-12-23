#pragma once

#include "Icons.h"
#include "Theme.h"

#include <QAbstractButton>
#include <QLabel>
#include <QLayout>
#include <QPushButton>
#include <QVariantAnimation>
#include <QWidget>

#include <optional>

class QLineEdit;
class QPainter;

// The pieces the windows are made of, drawn here so that they look the same
// everywhere and follow the light and dark themes.
namespace Ui {

// The system's accent color, for buttons, selection and switches.
QColor accent(const QWidget *widget);

// A connection's picture, for the windows and for item views.
void paintAvatar(QPainter &painter, const QRectF &box, const QString &initials, const QString &key, bool ghost,
                 bool dark);

// A label in one of the theme's inks. Plain text unless told otherwise:
// much of what it shows comes from outside.
class Text : public QLabel
{
    Q_OBJECT

public:
    enum class Ink { Primary, Secondary, Faint, Tone, Accent };

    explicit Text(const QString &text = {}, Ink ink = Ink::Primary, QWidget *parent = nullptr);
    Text(const QString &text, qreal scale, int weight = QFont::Normal, Ink ink = Ink::Primary, QWidget *parent = nullptr);

    void setInk(Ink ink);
    // also makes the ink Tone
    void setTone(Theme::Tone tone);
    // only what changed, so that the accessibility of macOS is not told
    // of every refresh
    void setTextIfChanged(const QString &text);

protected:
    void changeEvent(QEvent *event) override;

private:
    void apply();

    Ink m_ink;
    Theme::Tone m_tone = Theme::Tone::Idle;
};

// A connection's picture: its initials on its pair of colors.
class Avatar : public QWidget
{
    Q_OBJECT

public:
    explicit Avatar(int size, QWidget *parent = nullptr);

    // `key` picks the colors; a ghost has none, for what TunnelDeck only sees.
    void set(const QString &initials, const QString &key, bool ghost = false);

    QSize sizeHint() const override { return {m_size, m_size}; }

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    int m_size;
    QString m_initials;
    QString m_key;
    bool m_ghost = false;
};

// A state in words, on its color, with a dot that breathes while something
// goes on.
class Pill : public QWidget
{
    Q_OBJECT

public:
    explicit Pill(QWidget *parent = nullptr);

    void set(Theme::Tone tone, const QString &text);
    Theme::Tone tone() const { return m_tone; }
    QString text() const { return m_text; }

    QSize sizeHint() const override;
    QSize minimumSizeHint() const override { return sizeHint(); }

protected:
    void paintEvent(QPaintEvent *event) override;
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    void animate();

    Theme::Tone m_tone = Theme::Tone::Idle;
    QString m_text;
    QVariantAnimation m_breath;
};

// A small round dot in a tone; hollow for "nothing".
class Dot : public QWidget
{
    Q_OBJECT

public:
    explicit Dot(QWidget *parent = nullptr);
    void set(Theme::Tone tone, bool hollow = false);
    QSize sizeHint() const override { return {10, 10}; }

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    Theme::Tone m_tone = Theme::Tone::Idle;
    bool m_hollow = true;
};

// An on and off switch.
class Switch : public QAbstractButton
{
    Q_OBJECT

public:
    explicit Switch(QWidget *parent = nullptr);

    // on, but not there yet: drawn paler
    void setBusy(bool busy);
    // without the animation, for a state read from outside
    void setCheckedQuietly(bool on);

    QSize sizeHint() const override { return {36, 22}; }

protected:
    void paintEvent(QPaintEvent *event) override;
    void nextCheckState() override;
    void checkStateSet() override;

private:
    void slideTo(bool on);

    bool m_busy = false;
    qreal m_position = 0; // 0 off, 1 on
    QVariantAnimation m_motion;
};

// How long is left, as a ring that empties.
class Ring : public QWidget
{
    Q_OBJECT

public:
    explicit Ring(int size, QWidget *parent = nullptr);
    void set(qint64 left, qint64 total, const QString &text);
    QSize sizeHint() const override { return {m_size, m_size}; }

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    int m_size;
    qreal m_fraction = 1;
    QString m_text;
};

// Something under way, with no end in sight.
class ActivityBar : public QWidget
{
    Q_OBJECT

public:
    explicit ActivityBar(QWidget *parent = nullptr);
    QSize sizeHint() const override { return {120, 3}; }

protected:
    void paintEvent(QPaintEvent *event) override;
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    QVariantAnimation m_sweep;
};

// A fact in a small box: an icon and a few words.
class Chip : public QWidget
{
    Q_OBJECT

public:
    explicit Chip(QWidget *parent = nullptr);
    void set(std::optional<Icons::Name> icon, const QString &text, bool mono = false);
    QString text() const { return m_text; }

    QSize sizeHint() const override;
    QSize minimumSizeHint() const override { return sizeHint(); }

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    std::optional<Icons::Name> m_icon;
    QString m_text;
    bool m_mono = false;
};

class Button : public QPushButton
{
    Q_OBJECT

public:
    enum class Kind {
        Primary, // filled with the accent
        Plain,   // on a card
        Tinted,  // the tone's ink on its tint; the accent's without a tone
        Link,    // only words
    };

    explicit Button(const QString &text, Kind kind = Kind::Plain, QWidget *parent = nullptr);

    void setKind(Kind kind);
    void setTone(std::optional<Theme::Tone> tone);
    void setGlyph(std::optional<Icons::Name> glyph);
    void setLarge(bool large);

    QSize sizeHint() const override;
    QSize minimumSizeHint() const override { return sizeHint(); }

protected:
    void paintEvent(QPaintEvent *event) override;
    void enterEvent(QEnterEvent *event) override;
    void leaveEvent(QEvent *event) override;

private:
    QColor ink() const;

    Kind m_kind;
    std::optional<Theme::Tone> m_tone;
    std::optional<Icons::Name> m_glyph;
    bool m_large = false;
    bool m_hover = false;
};

// A line to type in, sunken, lit by the accent while it has the focus and
// edged in red when what it holds was refused.
class Field : public QWidget
{
    Q_OBJECT

public:
    explicit Field(const QString &placeholder = {}, QWidget *parent = nullptr);

    QLineEdit *edit() const { return m_edit; }
    QString text() const;
    void setText(const QString &text);
    void setMono(bool mono);
    void setProblem(bool problem);
    bool hasProblem() const { return m_problem; }

signals:
    void textEdited();

protected:
    void paintEvent(QPaintEvent *event) override;
    void changeEvent(QEvent *event) override;
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    QLineEdit *m_edit;
    bool m_problem = false;
};

// A borderless button with only an icon, and its words as a tooltip.
class IconButton : public QAbstractButton
{
    Q_OBJECT

public:
    IconButton(Icons::Name glyph, const QString &tip, QWidget *parent = nullptr);
    QSize sizeHint() const override { return {28, 28}; }

protected:
    void paintEvent(QPaintEvent *event) override;
    void enterEvent(QEnterEvent *event) override;
    void leaveEvent(QEvent *event) override;

private:
    Icons::Name m_glyph;
    bool m_hover = false;
};

// Tabs as a segmented control.
class Segmented : public QWidget
{
    Q_OBJECT

public:
    explicit Segmented(const QStringList &labels, QWidget *parent = nullptr);

    int current() const { return m_current; }
    void setCurrent(int index);
    void setLabel(int index, const QString &label);

    QSize sizeHint() const override;
    QSize minimumSizeHint() const override { return sizeHint(); }

signals:
    void currentChanged(int index);

protected:
    void paintEvent(QPaintEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    QList<QRectF> segments() const;

    QStringList m_labels;
    int m_current = 0;
};

// A raised, rounded surface; optionally washed with a connection's colors
// and lit by a state.
class Card : public QWidget
{
    Q_OBJECT

public:
    explicit Card(QWidget *parent = nullptr);

    void setRadius(qreal radius) { m_radius = radius; update(); }
    // `key` as for Avatar; empty for none
    void setWash(const QString &key, qreal strength = 0.16);
    void setGlow(std::optional<Theme::Tone> tone);
    // a plain tint in a tone, with an edge of the same
    void setToneFill(std::optional<Theme::Tone> tone);
    void setSurface(bool sunken) { m_sunken = sunken; update(); }
    // lights up under the pointer and reports clicks
    void setClickable(bool clickable);
    // only drawn under the pointer, unless washed or toned
    void setFlat(bool flat) { m_flat = flat; update(); }

signals:
    void clicked();

protected:
    void paintEvent(QPaintEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;
    void enterEvent(QEnterEvent *event) override;
    void leaveEvent(QEvent *event) override;

private:
    bool m_clickable = false;
    bool m_hover = false;
    bool m_flat = false;
    qreal m_radius = 12;
    QString m_wash;
    qreal m_strength = 0.16;
    std::optional<Theme::Tone> m_glow;
    std::optional<Theme::Tone> m_toneFill;
    bool m_sunken = false;
};

// Lays its items out in rows, as words on a page.
class FlowLayout : public QLayout
{
public:
    explicit FlowLayout(QWidget *parent = nullptr, int spacing = 6);
    ~FlowLayout() override;

    void addItem(QLayoutItem *item) override;
    int count() const override { return int(m_items.size()); }
    QLayoutItem *itemAt(int index) const override { return m_items.value(index); }
    QLayoutItem *takeAt(int index) override;
    Qt::Orientations expandingDirections() const override { return {}; }
    bool hasHeightForWidth() const override { return true; }
    int heightForWidth(int width) const override { return arrange(QRect(0, 0, width, 0), false); }
    QSize minimumSize() const override;
    QSize sizeHint() const override { return minimumSize(); }
    void setGeometry(const QRect &rect) override;

private:
    int arrange(const QRect &rect, bool apply) const;

    QList<QLayoutItem *> m_items;
    int m_gap;
};

// Removes and deletes what a layout holds.
void clear(QLayout *layout);

// An icon, white on a pair of colors: what a tile, a choice or a step is
// about.
class Badge : public QWidget
{
    Q_OBJECT

public:
    Badge(Icons::Name icon, const QColor &from, const QColor &to, int size = 22, QWidget *parent = nullptr);
    void set(Icons::Name icon, const QColor &from, const QColor &to);
    QSize sizeHint() const override { return {m_size, m_size}; }

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    Icons::Name m_icon;
    QColor m_from;
    QColor m_to;
    int m_size;
};

// One of a few choices, as a card that is pressed whole: its badge, its
// name and a line on what it means. Checkable ones are a radio group's,
// with a mark for the chosen one; the others lead somewhere, with an arrow.
class OptionCard : public QAbstractButton
{
    Q_OBJECT

public:
    OptionCard(Icons::Name icon, const QColor &from, const QColor &to, const QString &title, const QString &text,
               QWidget *parent = nullptr);

    // stacked, with the badge on top: for a row of a few
    void setUpright(bool upright);
    // a few words beside the name, as "Recommended"
    void setTag(const QString &tag);
    // what shows under the words only while this one is chosen
    void setExtra(QWidget *extra);

    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;
    bool hasHeightForWidth() const override { return true; }
    int heightForWidth(int width) const override;

protected:
    void paintEvent(QPaintEvent *event) override;
    void enterEvent(QEnterEvent *event) override;
    void leaveEvent(QEvent *event) override;
    void resizeEvent(QResizeEvent *event) override;
    void checkStateSet() override;
    void nextCheckState() override;

private:
    struct Places
    {
        QRectF badge;
        QRectF title;
        QRectF tag;
        QRectF text;
        QRectF mark;
        QRectF extra;
        int height = 0;
    };
    Places places(int width) const;

    Icons::Name m_icon;
    QColor m_from;
    QColor m_to;
    QString m_title;
    QString m_text;
    QString m_tag;
    QWidget *m_extra = nullptr;
    bool m_upright = false;
    bool m_hover = false;
};

// Which of a few checkable cards is chosen.
class OptionGroup : public QObject
{
    Q_OBJECT

public:
    explicit OptionGroup(QObject *parent = nullptr);
    void add(OptionCard *card);
    int current() const;
    void setCurrent(int index);
    OptionCard *card(int index) const { return m_cards.value(index); }

signals:
    void currentChanged(int index);

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    QList<OptionCard *> m_cards;
};

// How far along a few steps one is: a dot for each.
class Steps : public QWidget
{
    Q_OBJECT

public:
    explicit Steps(int count, QWidget *parent = nullptr);
    void setCurrent(int index);
    int current() const { return m_current; }
    QSize sizeHint() const override;

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    int m_count;
    int m_current = 0;
};

// Something to copy as it is: a command, a fingerprint.
class CodeBlock : public QWidget
{
    Q_OBJECT

public:
    explicit CodeBlock(QWidget *parent = nullptr);
    void setText(const QString &text);
    QString text() const;

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    Text *m_text;
    IconButton *m_copy;
};

} // namespace Ui
