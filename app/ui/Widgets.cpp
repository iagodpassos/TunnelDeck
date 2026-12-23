#include "Widgets.h"

#include <QClipboard>
#include <QEvent>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QStyle>
#include <QTextLayout>
#include <QTimer>

#include <algorithm>

using namespace Qt::StringLiterals;

namespace {

QColor mix(const QColor &a, const QColor &b, qreal t)
{
    const auto lerp = [t](float x, float y) { return x + (y - x) * float(t); };
    QColor out;
    out.setRgbF(lerp(a.redF(), b.redF()), lerp(a.greenF(), b.greenF()), lerp(a.blueF(), b.blueF()),
                lerp(a.alphaF(), b.alphaF()));
    return out;
}

QColor withAlpha(QColor c, qreal alpha)
{
    c.setAlphaF(float(alpha));
    return c;
}

bool breathes(Theme::Tone tone)
{
    return tone == Theme::Tone::Busy || tone == Theme::Tone::Input || tone == Theme::Tone::Again;
}

} // namespace

QColor Ui::accent(const QWidget *widget)
{
#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
    const QColor c = (widget ? widget->palette() : QPalette()).color(QPalette::Accent);
    if (c.isValid() && c.saturation() > 40)
        return c;
#endif
    return Theme::surfaces(Theme::isDark(widget)).accent;
}

void Ui::paintAvatar(QPainter &p, const QRectF &box, const QString &initials, const QString &key, bool ghost,
                     bool dark)
{
    p.save();
    p.setRenderHint(QPainter::Antialiasing);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    const QRectF r = box.adjusted(0.5, 0.5, -0.5, -0.5);
    const qreal side = box.width();
    const qreal radius = side * 0.29;
    QColor letters = Qt::white;
    if (ghost) {
        p.setPen(QPen(s.line, 1));
        p.setBrush(s.sunken);
        letters = s.text3;
    } else {
        const auto [from, to] = Theme::identity(key);
        QLinearGradient g(r.topLeft(), r.bottomRight());
        g.setColorAt(0, from);
        g.setColorAt(1, to);
        p.setBrush(g);
        p.setPen(QPen(QColor(255, 255, 255, 60), 0.8));
    }
    p.drawRoundedRect(r, radius, radius);
    QFont f = Theme::font(1.0, QFont::Bold);
    f.setPixelSize(qMax(9, qRound(side * 0.37)));
    p.setFont(f);
    p.setPen(letters);
    p.drawText(box, Qt::AlignCenter, initials);
    p.restore();
}

// ---- Text

Ui::Text::Text(const QString &text, Ink ink, QWidget *parent)
    : QLabel(parent)
    , m_ink(ink)
{
    setTextFormat(Qt::PlainText);
    setText(text);
    apply();
}

Ui::Text::Text(const QString &text, qreal scale, int weight, Ink ink, QWidget *parent)
    : Text(text, ink, parent)
{
    setFont(Theme::font(scale, weight));
}

void Ui::Text::setInk(Ink ink)
{
    m_ink = ink;
    apply();
}

void Ui::Text::setTone(Theme::Tone tone)
{
    m_ink = Ink::Tone;
    m_tone = tone;
    apply();
}

void Ui::Text::setTextIfChanged(const QString &text)
{
    if (QLabel::text() != text)
        setText(text);
}

void Ui::Text::changeEvent(QEvent *event)
{
    QLabel::changeEvent(event);
    if (event->type() == QEvent::PaletteChange || event->type() == QEvent::ThemeChange)
        apply();
}

void Ui::Text::apply()
{
    const bool dark = Theme::isDark(this);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    QColor color;
    switch (m_ink) {
    case Ink::Primary:
        color = s.text;
        break;
    case Ink::Secondary:
        color = s.text2;
        break;
    case Ink::Faint:
        color = s.text3;
        break;
    case Ink::Tone:
        color = Theme::ink(m_tone, dark);
        break;
    case Ink::Accent:
        color = accent(this);
        break;
    }
    // setting it changes the palette again: only a real change goes on
    if (palette().color(QPalette::WindowText) == color && palette().isBrushSet(QPalette::Active, QPalette::WindowText))
        return;
    QPalette p = palette();
    p.setColor(QPalette::WindowText, color);
    setPalette(p);
}

// ---- Avatar

Ui::Avatar::Avatar(int size, QWidget *parent)
    : QWidget(parent)
    , m_size(size)
{
    setFixedSize(size, size);
}

void Ui::Avatar::set(const QString &initials, const QString &key, bool ghost)
{
    if (initials == m_initials && key == m_key && ghost == m_ghost)
        return;
    m_initials = initials;
    m_key = key;
    m_ghost = ghost;
    setAccessibleName(initials);
    update();
}

void Ui::Avatar::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    paintAvatar(p, QRectF(rect()), m_initials, m_key, m_ghost, Theme::isDark(this));
}

// ---- Pill

Ui::Pill::Pill(QWidget *parent)
    : QWidget(parent)
{
    setFont(Theme::font(0.92, QFont::DemiBold));
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    m_breath.setStartValue(1.0);
    m_breath.setKeyValueAt(0.5, 0.3);
    m_breath.setEndValue(1.0);
    m_breath.setDuration(1400);
    m_breath.setLoopCount(-1);
    connect(&m_breath, &QVariantAnimation::valueChanged, this, qOverload<>(&QWidget::update));
}

void Ui::Pill::set(Theme::Tone tone, const QString &text)
{
    if (tone == m_tone && text == m_text)
        return;
    const bool resized = text != m_text;
    m_tone = tone;
    m_text = text;
    setAccessibleName(text);
    if (resized)
        updateGeometry();
    animate();
    update();
}

QSize Ui::Pill::sizeHint() const
{
    const QFontMetrics fm(font());
    return {9 + 7 + 6 + fm.horizontalAdvance(m_text) + 10, qMax(22, fm.height() + 6)};
}

void Ui::Pill::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const QRectF r = QRectF(rect());
    p.setPen(Qt::NoPen);
    p.setBrush(Theme::tint(m_tone, dark));
    p.drawRoundedRect(r, r.height() / 2, r.height() / 2);
    QColor dot = Theme::fill(m_tone, dark);
    if (m_breath.state() == QAbstractAnimation::Running)
        dot.setAlphaF(float(m_breath.currentValue().toReal()));
    p.setBrush(dot);
    p.drawEllipse(QPointF(9 + 3.5, r.center().y()), 3.5, 3.5);
    p.setPen(Theme::ink(m_tone, dark));
    p.drawText(r.adjusted(9 + 7 + 6, 0, 0, 0), Qt::AlignVCenter | Qt::AlignLeft, m_text);
}

void Ui::Pill::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    animate();
}

void Ui::Pill::hideEvent(QHideEvent *event)
{
    QWidget::hideEvent(event);
    m_breath.stop();
}

void Ui::Pill::animate()
{
    if (breathes(m_tone) && isVisible()) {
        if (m_breath.state() != QAbstractAnimation::Running)
            m_breath.start();
    } else {
        m_breath.stop();
    }
}

// ---- Dot

Ui::Dot::Dot(QWidget *parent)
    : QWidget(parent)
{
    setFixedSize(10, 10);
}

void Ui::Dot::set(Theme::Tone tone, bool hollow)
{
    if (tone == m_tone && hollow == m_hollow)
        return;
    m_tone = tone;
    m_hollow = hollow;
    update();
}

void Ui::Dot::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QColor c = Theme::fill(m_tone, Theme::isDark(this));
    const QPointF center = QRectF(rect()).center();
    if (m_hollow) {
        p.setPen(QPen(c, 1.5));
        p.setBrush(Qt::NoBrush);
        p.drawEllipse(center, 3.3, 3.3);
    } else {
        p.setPen(Qt::NoPen);
        p.setBrush(c);
        p.drawEllipse(center, 4, 4);
    }
}

// ---- Switch

Ui::Switch::Switch(QWidget *parent)
    : QAbstractButton(parent)
{
    setCheckable(true);
    setCursor(Qt::PointingHandCursor);
    setFixedSize(sizeHint());
    m_motion.setDuration(160);
    m_motion.setEasingCurve(QEasingCurve::OutCubic);
    connect(&m_motion, &QVariantAnimation::valueChanged, this, [this](const QVariant &v) {
        m_position = v.toReal();
        update();
    });
}

void Ui::Switch::setBusy(bool busy)
{
    if (busy == m_busy)
        return;
    m_busy = busy;
    update();
}

void Ui::Switch::setCheckedQuietly(bool on)
{
    const qreal end = on ? 1 : 0;
    // a click on its way there
    if (on == isChecked() && m_motion.state() == QAbstractAnimation::Running && m_motion.endValue().toReal() == end)
        return;
    {
        const QSignalBlocker blocker(this);
        setChecked(on);
    }
    m_motion.stop();
    m_position = end;
    update();
}

void Ui::Switch::nextCheckState()
{
    // A click, for which checkStateSet is not called. The knob sets off first, so that a slot of toggled that
    // reads the state back from outside finds it on its way.
    slideTo(!isChecked());
    QAbstractButton::nextCheckState();
}

void Ui::Switch::checkStateSet()
{
    slideTo(isChecked());
}

void Ui::Switch::slideTo(bool on)
{
    m_motion.stop();
    m_motion.setStartValue(m_position);
    m_motion.setEndValue(on ? 1.0 : 0.0);
    m_motion.start();
}

void Ui::Switch::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    if (!isEnabled())
        p.setOpacity(0.45);
    const QRectF track = QRectF(rect()).adjusted(1, 1, -1, -1);
    const QColor off = dark ? QColor(0x3a3a3f) : QColor(0xe1e1e6);
    QColor on = accent(this);
    if (m_busy)
        on = mix(on, off, 0.45);
    p.setPen(Qt::NoPen);
    p.setBrush(mix(off, on, m_position));
    p.drawRoundedRect(track, track.height() / 2, track.height() / 2);
    if (hasFocus()) {
        p.setPen(QPen(withAlpha(accent(this), 0.5), 2));
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(track.adjusted(-0.5, -0.5, 0.5, 0.5), track.height() / 2, track.height() / 2);
    }
    const qreal d = track.height() - 4;
    const qreal x = track.left() + 2 + m_position * (track.width() - d - 4);
    const QRectF knob(x, track.top() + 2, d, d);
    p.setPen(Qt::NoPen);
    p.setBrush(QColor(0, 0, 0, dark ? 90 : 45));
    p.drawEllipse(knob.translated(0, 0.6).adjusted(-0.3, -0.3, 0.3, 0.3));
    p.setBrush(Qt::white);
    p.drawEllipse(knob);
    Q_UNUSED(s)
}

// ---- Ring

Ui::Ring::Ring(int size, QWidget *parent)
    : QWidget(parent)
    , m_size(size)
{
    setFixedSize(size, size);
}

void Ui::Ring::set(qint64 left, qint64 total, const QString &text)
{
    m_fraction = total > 0 ? std::clamp(qreal(left) / qreal(total), 0.0, 1.0) : 0;
    m_text = text;
    setAccessibleName(text);
    update();
}

void Ui::Ring::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const qreal width = qMax(2.0, m_size * 0.09);
    const QRectF r = QRectF(rect()).adjusted(width / 2 + 0.5, width / 2 + 0.5, -width / 2 - 0.5, -width / 2 - 0.5);
    p.setPen(QPen(Theme::tint(Theme::Tone::Input, dark), width));
    p.drawEllipse(r);
    QPen arc(Theme::fill(Theme::Tone::Input, dark), width);
    arc.setCapStyle(Qt::RoundCap);
    p.setPen(arc);
    p.drawArc(r, 90 * 16, -qRound(m_fraction * 360 * 16));
    if (!m_text.isEmpty()) {
        QFont f = Theme::font(1.0, QFont::Bold);
        f.setPixelSize(qMax(8, qRound(m_size * 0.27)));
        p.setFont(f);
        p.setPen(Theme::ink(Theme::Tone::Input, dark));
        p.drawText(rect(), Qt::AlignCenter, m_text);
    }
}

// ---- ActivityBar

Ui::ActivityBar::ActivityBar(QWidget *parent)
    : QWidget(parent)
{
    setFixedHeight(3);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_sweep.setStartValue(-0.4);
    m_sweep.setEndValue(1.0);
    m_sweep.setDuration(1400);
    m_sweep.setEasingCurve(QEasingCurve::InOutSine);
    m_sweep.setLoopCount(-1);
    connect(&m_sweep, &QVariantAnimation::valueChanged, this, qOverload<>(&QWidget::update));
}

void Ui::ActivityBar::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const QRectF r = QRectF(rect());
    QPainterPath clip;
    clip.addRoundedRect(r, 1.5, 1.5);
    p.setClipPath(clip);
    p.fillRect(r, Theme::tint(Theme::Tone::Busy, dark));
    const qreal at = m_sweep.currentValue().isValid() ? m_sweep.currentValue().toReal() : 0.0;
    const QRectF moving(r.left() + at * r.width(), r.top(), r.width() * 0.4, r.height());
    p.setPen(Qt::NoPen);
    p.setBrush(Theme::fill(Theme::Tone::Busy, dark));
    p.drawRoundedRect(moving, 1.5, 1.5);
}

void Ui::ActivityBar::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    m_sweep.start();
}

void Ui::ActivityBar::hideEvent(QHideEvent *event)
{
    QWidget::hideEvent(event);
    m_sweep.stop();
}

// ---- Chip

Ui::Chip::Chip(QWidget *parent)
    : QWidget(parent)
{
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

void Ui::Chip::set(std::optional<Icons::Name> icon, const QString &text, bool mono)
{
    if (icon == m_icon && text == m_text && mono == m_mono)
        return;
    m_icon = icon;
    m_text = text;
    m_mono = mono;
    setFont(mono ? Theme::mono(0.9) : Theme::font(0.88));
    setAccessibleName(text);
    updateGeometry();
    update();
}

QSize Ui::Chip::sizeHint() const
{
    const QFontMetrics fm(font());
    const int icon = m_icon ? 12 + 5 : 0;
    return {7 + icon + fm.horizontalAdvance(m_text) + 8, qMax(20, fm.height() + 6)};
}

void Ui::Chip::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    const QRectF r = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    p.setPen(QPen(s.line, 1));
    p.setBrush(s.sunken);
    p.drawRoundedRect(r, 6, 6);
    qreal x = 7;
    const QColor ink = m_mono ? s.text : s.text2;
    if (m_icon) {
        const QPixmap pm = Icons::pixmap(*m_icon, s.text2, 12, devicePixelRatioF());
        p.drawPixmap(QPointF(x, (height() - 12) / 2.0), pm);
        x += 12 + 5;
    }
    p.setPen(ink);
    p.drawText(QRectF(x, 0, width() - x, height()), Qt::AlignVCenter | Qt::AlignLeft, m_text);
}

// ---- Button

Ui::Button::Button(const QString &text, Kind kind, QWidget *parent)
    : QPushButton(text, parent)
    , m_kind(kind)
{
    setFont(Theme::font(0.96, QFont::Medium));
    setCursor(Qt::PointingHandCursor);
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

void Ui::Button::setKind(Kind kind)
{
    if (kind == m_kind)
        return;
    m_kind = kind;
    update();
}

void Ui::Button::setTone(std::optional<Theme::Tone> tone)
{
    if (tone == m_tone)
        return;
    m_tone = tone;
    update();
}

void Ui::Button::setGlyph(std::optional<Icons::Name> glyph)
{
    m_glyph = glyph;
    updateGeometry();
    update();
}

void Ui::Button::setLarge(bool large)
{
    m_large = large;
    setFont(Theme::font(large ? 1.0 : 0.96, QFont::Medium));
    updateGeometry();
}

QSize Ui::Button::sizeHint() const
{
    const QFontMetrics fm(font());
    const int pad = m_kind == Kind::Link ? 6 : (m_large ? 16 : 11);
    const int glyph = m_glyph ? 14 + (text().isEmpty() ? 0 : 6) : 0;
    const int h = m_large ? qMax(32, fm.height() + 14) : qMax(26, fm.height() + 9);
    const int w = text().isEmpty() ? h : pad * 2 + glyph + fm.horizontalAdvance(text());
    return {w, h};
}

QColor Ui::Button::ink() const
{
    const bool dark = Theme::isDark(this);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    switch (m_kind) {
    case Kind::Primary:
        return Qt::white;
    case Kind::Plain:
        return s.text;
    case Kind::Tinted:
        return m_tone ? Theme::ink(*m_tone, dark) : accent(this);
    case Kind::Link:
        return m_tone ? Theme::ink(*m_tone, dark) : s.text2;
    }
    return s.text;
}

void Ui::Button::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    if (!isEnabled())
        p.setOpacity(0.4);
    const QRectF r = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    const qreal radius = m_large ? 8 : 7;
    QColor bg;
    QPen edge = Qt::NoPen;
    switch (m_kind) {
    case Kind::Primary:
        bg = accent(this);
        if (m_hover && isEnabled())
            bg = bg.lighter(108);
        break;
    case Kind::Plain:
        bg = m_hover && isEnabled() ? mix(s.card, s.text, dark ? 0.06 : 0.03) : s.card;
        edge = QPen(s.line, 1);
        break;
    case Kind::Tinted: {
        const QColor base = m_tone ? Theme::fill(*m_tone, dark) : accent(this);
        bg = withAlpha(base, (dark ? 0.22 : 0.13) + (m_hover && isEnabled() ? 0.06 : 0));
        break;
    }
    case Kind::Link:
        bg = m_hover && isEnabled() ? s.hover : QColor(Qt::transparent);
        break;
    }
    if (isDown())
        bg = mix(bg, dark ? QColor(Qt::white) : QColor(Qt::black), 0.08);
    p.setPen(edge);
    p.setBrush(bg);
    p.drawRoundedRect(r, radius, radius);
    if (hasFocus() && focusPolicy() != Qt::NoFocus) {
        p.setPen(QPen(withAlpha(accent(this), 0.55), 2));
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(r.adjusted(1, 1, -1, -1), radius - 1, radius - 1);
    }

    const QColor color = ink();
    const QFontMetrics fm(font());
    const int glyph = m_glyph ? 14 : 0;
    const int gap = m_glyph && !text().isEmpty() ? 6 : 0;
    const qreal content = glyph + gap + fm.horizontalAdvance(text());
    qreal x = (width() - content) / 2.0;
    if (m_glyph) {
        p.drawPixmap(QPointF(x, (height() - 14) / 2.0), Icons::pixmap(*m_glyph, color, 14, devicePixelRatioF()));
        x += glyph + gap;
    }
    p.setPen(color);
    p.drawText(QRectF(x, 0, width() - x, height()), Qt::AlignVCenter | Qt::AlignLeft, text());
}

void Ui::Button::enterEvent(QEnterEvent *event)
{
    QPushButton::enterEvent(event);
    m_hover = true;
    update();
}

void Ui::Button::leaveEvent(QEvent *event)
{
    QPushButton::leaveEvent(event);
    m_hover = false;
    update();
}

// ---- Field

Ui::Field::Field(const QString &placeholder, QWidget *parent)
    : QWidget(parent)
    , m_edit(new QLineEdit)
{
    m_edit->setFrame(false);
    m_edit->setPlaceholderText(placeholder);
    m_edit->setAttribute(Qt::WA_MacShowFocusRect, false);
    m_edit->installEventFilter(this);
    QPalette clear = m_edit->palette();
    clear.setColor(QPalette::Base, Qt::transparent);
    m_edit->setPalette(clear);
    setFocusProxy(m_edit);
    auto *layout = new QHBoxLayout(this);
    layout->setContentsMargins(9, 4, 9, 4);
    layout->addWidget(m_edit);
    connect(m_edit, &QLineEdit::textEdited, this, [this] {
        setProblem(false);
        emit textEdited();
    });
}

QString Ui::Field::text() const
{
    return m_edit->text();
}

void Ui::Field::setText(const QString &text)
{
    if (m_edit->text() != text)
        m_edit->setText(text);
    m_edit->setCursorPosition(0);
}

void Ui::Field::setMono(bool mono)
{
    m_edit->setFont(mono ? Theme::mono(0.95) : Theme::font());
}

void Ui::Field::setProblem(bool problem)
{
    if (problem == m_problem)
        return;
    m_problem = problem;
    update();
}

bool Ui::Field::eventFilter(QObject *watched, QEvent *event)
{
    if (watched == m_edit && (event->type() == QEvent::FocusIn || event->type() == QEvent::FocusOut))
        update();
    return QWidget::eventFilter(watched, event);
}

void Ui::Field::changeEvent(QEvent *event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::EnabledChange)
        update();
}

void Ui::Field::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    const QRectF r = QRectF(rect()).adjusted(1, 1, -1, -1);
    if (!isEnabled())
        p.setOpacity(0.55);
    p.setPen(QPen(m_problem ? Theme::fill(Theme::Tone::Failed, dark) : s.line, 1));
    p.setBrush(s.sunken);
    p.drawRoundedRect(r, 7, 7);
    if (m_edit->hasFocus()) {
        const QColor ring = m_problem ? Theme::fill(Theme::Tone::Failed, dark) : accent(this);
        p.setPen(QPen(withAlpha(ring, 0.6), 2));
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(r.adjusted(0.5, 0.5, -0.5, -0.5), 6.5, 6.5);
    }
}

// ---- IconButton

Ui::IconButton::IconButton(Icons::Name glyph, const QString &tip, QWidget *parent)
    : QAbstractButton(parent)
    , m_glyph(glyph)
{
    setToolTip(tip);
    setAccessibleName(tip);
    setCursor(Qt::PointingHandCursor);
    setFixedSize(sizeHint());
}

void Ui::IconButton::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    if (m_hover || isDown() || hasFocus()) {
        p.setPen(Qt::NoPen);
        p.setBrush(isDown() ? mix(s.hover, s.text, 0.06) : s.hover);
        p.drawRoundedRect(QRectF(rect()).adjusted(1, 1, -1, -1), 7, 7);
    }
    p.drawPixmap(QPointF((width() - 15) / 2.0, (height() - 15) / 2.0),
                 Icons::pixmap(m_glyph, isChecked() ? accent(this) : s.text2, 15, devicePixelRatioF()));
}

void Ui::IconButton::enterEvent(QEnterEvent *event)
{
    QAbstractButton::enterEvent(event);
    m_hover = true;
    update();
}

void Ui::IconButton::leaveEvent(QEvent *event)
{
    QAbstractButton::leaveEvent(event);
    m_hover = false;
    update();
}

// ---- Segmented

Ui::Segmented::Segmented(const QStringList &labels, QWidget *parent)
    : QWidget(parent)
    , m_labels(labels)
{
    setFont(Theme::font(0.95));
    setFocusPolicy(Qt::TabFocus);
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    setAccessibleName(labels.value(0));
}

void Ui::Segmented::setCurrent(int index)
{
    if (index == m_current || index < 0 || index >= m_labels.size())
        return;
    m_current = index;
    setAccessibleName(m_labels[index]);
    update();
    emit currentChanged(index);
}

void Ui::Segmented::setLabel(int index, const QString &label)
{
    if (index < 0 || index >= m_labels.size() || m_labels[index] == label)
        return;
    m_labels[index] = label;
    updateGeometry();
    update();
}

QList<QRectF> Ui::Segmented::segments() const
{
    QFont bold = font();
    bold.setWeight(QFont::DemiBold);
    const QFontMetrics fm(bold);
    QList<QRectF> out;
    qreal x = 2;
    for (const QString &label : m_labels) {
        const qreal w = fm.horizontalAdvance(label) + 28;
        out.append(QRectF(x, 2, w, height() - 4));
        x += w + 2;
    }
    return out;
}

QSize Ui::Segmented::sizeHint() const
{
    QFont bold = font();
    bold.setWeight(QFont::DemiBold);
    const QFontMetrics fm(bold);
    int w = 2;
    for (const QString &label : m_labels)
        w += fm.horizontalAdvance(label) + 28 + 2;
    return {w, qMax(28, fm.height() + 12)};
}

void Ui::Segmented::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    const QRectF r = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    p.setPen(QPen(s.line, 1));
    p.setBrush(s.sunken);
    p.drawRoundedRect(r, 8, 8);
    const QList<QRectF> parts = segments();
    for (int i = 0; i < parts.size(); ++i) {
        QFont f = font();
        if (i == m_current) {
            p.setPen(Qt::NoPen);
            p.setBrush(QColor(0, 0, 0, dark ? 70 : 22));
            p.drawRoundedRect(parts[i].translated(0, 0.8), 6, 6);
            p.setPen(QPen(s.line, 1));
            p.setBrush(dark ? QColor(0x3a3a3f) : s.card);
            p.drawRoundedRect(parts[i], 6, 6);
            f.setWeight(QFont::DemiBold);
        }
        p.setFont(f);
        p.setPen(i == m_current ? s.text : s.text2);
        p.drawText(parts[i], Qt::AlignCenter, m_labels[i]);
    }
    if (hasFocus()) {
        p.setPen(QPen(withAlpha(accent(this), 0.55), 2));
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(r.adjusted(1, 1, -1, -1), 7, 7);
    }
}

void Ui::Segmented::mousePressEvent(QMouseEvent *event)
{
    const QList<QRectF> parts = segments();
    for (int i = 0; i < parts.size(); ++i) {
        if (parts[i].contains(event->position()))
            setCurrent(i);
    }
}

void Ui::Segmented::keyPressEvent(QKeyEvent *event)
{
    if (event->key() == Qt::Key_Left)
        setCurrent(m_current - 1);
    else if (event->key() == Qt::Key_Right)
        setCurrent(m_current + 1);
    else
        QWidget::keyPressEvent(event);
}

// ---- Card

Ui::Card::Card(QWidget *parent)
    : QWidget(parent)
{
}

void Ui::Card::setClickable(bool clickable)
{
    m_clickable = clickable;
    setCursor(clickable ? Qt::PointingHandCursor : Qt::ArrowCursor);
}

void Ui::Card::mouseReleaseEvent(QMouseEvent *event)
{
    if (m_clickable && event->button() == Qt::LeftButton && rect().contains(event->position().toPoint()))
        emit clicked();
    QWidget::mouseReleaseEvent(event);
}

void Ui::Card::enterEvent(QEnterEvent *event)
{
    QWidget::enterEvent(event);
    if (m_clickable) {
        m_hover = true;
        update();
    }
}

void Ui::Card::leaveEvent(QEvent *event)
{
    QWidget::leaveEvent(event);
    m_hover = false;
    update();
}

void Ui::Card::setWash(const QString &key, qreal strength)
{
    if (key == m_wash && strength == m_strength)
        return;
    m_wash = key;
    m_strength = strength;
    update();
}

void Ui::Card::setGlow(std::optional<Theme::Tone> tone)
{
    if (tone == m_glow)
        return;
    m_glow = tone;
    update();
}

void Ui::Card::setToneFill(std::optional<Theme::Tone> tone)
{
    if (tone == m_toneFill)
        return;
    m_toneFill = tone;
    update();
}

void Ui::Card::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    const QRectF r = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    QPainterPath shape;
    shape.addRoundedRect(r, m_radius, m_radius);

    if (m_flat && !m_toneFill && m_wash.isEmpty()) {
        if (m_hover)
            p.fillPath(shape, s.hover);
        return;
    }
    QColor base = m_sunken ? s.sunken : s.card;
    QPen edge(s.line, 1);
    if (m_toneFill) {
        const QColor tone = Theme::fill(*m_toneFill, dark);
        base = mix(base, tone, dark ? 0.16 : 0.10);
        edge = QPen(withAlpha(tone, 0.35), 1);
    }
    if (m_hover)
        base = mix(base, s.text, dark ? 0.05 : 0.025);
    if (!m_wash.isEmpty()) {
        const auto [a, b] = Theme::identity(m_wash);
        QLinearGradient g(r.topLeft(), r.bottomRight());
        g.setColorAt(0, mix(base, a, m_strength * (dark ? 1.3 : 1.0)));
        g.setColorAt(1, mix(base, b, m_strength * (dark ? 1.0 : 0.75)));
        p.fillPath(shape, g);
    } else {
        p.fillPath(shape, base);
    }
    if (m_glow) {
        p.save();
        p.setClipPath(shape);
        const QPointF center(r.right() - r.width() * 0.08, r.top() - r.height() * 0.15);
        QRadialGradient g(center, qMax(r.height() * 1.3, 140.0));
        g.setColorAt(0, withAlpha(Theme::fill(*m_glow, dark), dark ? 0.30 : 0.24));
        g.setColorAt(1, withAlpha(Theme::fill(*m_glow, dark), 0));
        p.fillRect(r, g);
        p.restore();
    }
    p.setPen(edge);
    p.setBrush(Qt::NoBrush);
    p.drawPath(shape);
}

// ---- FlowLayout

Ui::FlowLayout::FlowLayout(QWidget *parent, int spacing)
    : QLayout(parent)
    , m_gap(spacing)
{
    setContentsMargins(0, 0, 0, 0);
}

Ui::FlowLayout::~FlowLayout()
{
    while (QLayoutItem *item = takeAt(0))
        delete item;
}

void Ui::FlowLayout::addItem(QLayoutItem *item)
{
    m_items.append(item);
}

QLayoutItem *Ui::FlowLayout::takeAt(int index)
{
    return index >= 0 && index < m_items.size() ? m_items.takeAt(index) : nullptr;
}

QSize Ui::FlowLayout::minimumSize() const
{
    QSize size;
    for (const QLayoutItem *item : m_items)
        size = size.expandedTo(item->minimumSize());
    const QMargins m = contentsMargins();
    return size + QSize(m.left() + m.right(), m.top() + m.bottom());
}

void Ui::FlowLayout::setGeometry(const QRect &rect)
{
    QLayout::setGeometry(rect);
    arrange(rect, true);
}

int Ui::FlowLayout::arrange(const QRect &rect, bool apply) const
{
    const QRect area = rect.marginsRemoved(contentsMargins());
    int x = area.x();
    int y = area.y();
    int line = 0;
    for (QLayoutItem *item : m_items) {
        if (item->isEmpty())
            continue;
        const QSize hint = item->sizeHint();
        if (x + hint.width() > area.right() + 1 && line > 0) {
            x = area.x();
            y += line + m_gap;
            line = 0;
        }
        if (apply)
            item->setGeometry(QRect(QPoint(x, y), hint));
        x += hint.width() + m_gap;
        line = qMax(line, hint.height());
    }
    return y + line - rect.y() + contentsMargins().bottom();
}

void Ui::clear(QLayout *layout)
{
    while (QLayoutItem *item = layout->takeAt(0)) {
        if (QWidget *w = item->widget())
            delete w;
        if (QLayout *l = item->layout())
            clear(l);
        delete item;
    }
}

// ---- Badge

Ui::Badge::Badge(Icons::Name icon, const QColor &from, const QColor &to, int size, QWidget *parent)
    : QWidget(parent)
    , m_icon(icon)
    , m_from(from)
    , m_to(to)
    , m_size(size)
{
    setFixedSize(size, size);
}

void Ui::Badge::set(Icons::Name icon, const QColor &from, const QColor &to)
{
    m_icon = icon;
    m_from = from;
    m_to = to;
    update();
}

namespace {

void paintBadge(QPainter &p, const QRectF &box, Icons::Name icon, const QColor &from, const QColor &to, qreal ratio)
{
    QLinearGradient g(box.topLeft(), box.bottomRight());
    g.setColorAt(0, from);
    g.setColorAt(1, to);
    p.setPen(Qt::NoPen);
    p.setBrush(g);
    const qreal radius = box.width() * 0.28;
    p.drawRoundedRect(box, radius, radius);
    const int glyph = qRound(box.width() * 0.62);
    p.drawPixmap(QPointF(box.x() + (box.width() - glyph) / 2.0, box.y() + (box.height() - glyph) / 2.0),
                 Icons::pixmap(icon, Qt::white, glyph, ratio));
}

// how tall `text` is when wrapped at `width`
int wrappedHeight(const QString &text, const QFont &font, int width)
{
    if (text.isEmpty())
        return 0;
    return QFontMetrics(font).boundingRect(QRect(0, 0, qMax(width, 40), 10000), Qt::TextWordWrap, text).height();
}

} // namespace

void Ui::Badge::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    paintBadge(p, QRectF(rect()), m_icon, m_from, m_to, devicePixelRatioF());
}

// ---- OptionCard

Ui::OptionCard::OptionCard(Icons::Name icon, const QColor &from, const QColor &to, const QString &title,
                           const QString &text, QWidget *parent)
    : QAbstractButton(parent)
    , m_icon(icon)
    , m_from(from)
    , m_to(to)
    , m_title(title)
    , m_text(text)
{
    setCursor(Qt::PointingHandCursor);
    setFocusPolicy(Qt::StrongFocus);
    setAccessibleName(title);
    setAccessibleDescription(text);
    QSizePolicy policy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    policy.setHeightForWidth(true);
    setSizePolicy(policy);
}

void Ui::OptionCard::setUpright(bool upright)
{
    m_upright = upright;
    updateGeometry();
    update();
}

void Ui::OptionCard::setTag(const QString &tag)
{
    m_tag = tag;
    update();
}

void Ui::OptionCard::setExtra(QWidget *extra)
{
    m_extra = extra;
    extra->setParent(this);
    extra->setVisible(isChecked());
    updateGeometry();
}

Ui::OptionCard::Places Ui::OptionCard::places(int width) const
{
    Places at;
    const QFont titleFont = Theme::font(1.0, QFont::DemiBold);
    const QFont textFont = Theme::font(0.92);
    const int titleHeight = QFontMetrics(titleFont).height();
    if (m_upright) {
        const int pad = 14;
        const int inner = width - 2 * pad;
        at.badge = QRectF(pad, pad, 34, 34);
        at.title = QRectF(pad, at.badge.bottom() + 10, inner, titleHeight);
        // room for two lines, so that a row of them ends at the same height
        const int textHeight = qMax(wrappedHeight(m_text, textFont, inner), 2 * QFontMetrics(textFont).lineSpacing());
        at.text = QRectF(pad, at.title.bottom() + 3, inner, textHeight);
        at.mark = QRectF(width - pad - 14, pad + 10, 14, 14);
        at.height = qRound(at.text.bottom()) + pad;
        return at;
    }
    const int pad = 14;
    const qreal left = pad + 36 + 12;
    const qreal right = width - pad - 22 - 8;
    at.badge = QRectF(pad, pad, 36, 36);
    at.title = QRectF(left, pad - 1, right - left, titleHeight);
    if (!m_tag.isEmpty()) {
        const QFont tagFont = Theme::font(0.8, QFont::DemiBold);
        const int titleWidth = QFontMetrics(titleFont).horizontalAdvance(m_title);
        const int tagWidth = QFontMetrics(tagFont).horizontalAdvance(m_tag) + 14;
        at.tag = QRectF(left + titleWidth + 8, at.title.y() + 1, tagWidth, titleHeight - 2);
    }
    const int textHeight = wrappedHeight(m_text, textFont, int(right - left));
    at.text = QRectF(left, at.title.bottom() + 2, right - left, textHeight);
    qreal bottom = qMax(at.text.bottom(), at.badge.bottom());
    at.mark = QRectF(width - pad - 20, pad + 8, 20, 20);
    if (m_extra && isChecked()) {
        const int h = m_extra->sizeHint().height();
        at.extra = QRectF(left, bottom + 10, right - left + 30, h);
        bottom = at.extra.bottom();
    }
    at.height = qRound(bottom) + pad;
    return at;
}

QSize Ui::OptionCard::sizeHint() const
{
    const int w = m_upright ? 170 : 420;
    return {w, heightForWidth(w)};
}

QSize Ui::OptionCard::minimumSizeHint() const
{
    return {m_upright ? 130 : 260, 40};
}

int Ui::OptionCard::heightForWidth(int width) const
{
    return places(width).height;
}

void Ui::OptionCard::resizeEvent(QResizeEvent *event)
{
    QAbstractButton::resizeEvent(event);
    if (m_extra)
        m_extra->setGeometry(places(width()).extra.toRect());
}

void Ui::OptionCard::checkStateSet()
{
    QAbstractButton::checkStateSet();
    if (m_extra) {
        m_extra->setVisible(isChecked());
        m_extra->setGeometry(places(width()).extra.toRect());
    }
    updateGeometry();
    update();
}

void Ui::OptionCard::nextCheckState()
{
    // one of a group: pressed again, it stays chosen
    if (isCheckable() && !isChecked())
        setChecked(true);
}

void Ui::OptionCard::enterEvent(QEnterEvent *event)
{
    QAbstractButton::enterEvent(event);
    m_hover = true;
    update();
}

void Ui::OptionCard::leaveEvent(QEvent *event)
{
    QAbstractButton::leaveEvent(event);
    m_hover = false;
    update();
}

void Ui::OptionCard::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(this);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    const QColor lit = accent(this);
    const bool chosen = isCheckable() && isChecked();
    const QRectF r = QRectF(rect()).adjusted(1, 1, -1, -1);

    QColor base = s.card;
    if (chosen)
        base = mix(base, lit, dark ? 0.14 : 0.07);
    if (m_hover || isDown())
        base = mix(base, chosen ? lit : s.text, isDown() ? 0.08 : (dark ? 0.05 : 0.03));
    p.setBrush(base);
    p.setPen(chosen ? QPen(lit, 1.6) : QPen(s.line, 1));
    p.drawRoundedRect(r, 12, 12);
    if (hasFocus() && !chosen) {
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(withAlpha(lit, 0.7), 1.6));
        p.drawRoundedRect(r, 12, 12);
    }

    const Places at = places(width());
    paintBadge(p, at.badge, m_icon, m_from, m_to, devicePixelRatioF());
    p.setPen(s.text);
    p.setFont(Theme::font(1.0, QFont::DemiBold));
    p.drawText(at.title, Qt::AlignLeft | Qt::AlignVCenter | Qt::TextSingleLine,
               p.fontMetrics().elidedText(m_title, Qt::ElideRight, int(at.title.width())));
    if (!m_tag.isEmpty() && at.tag.isValid()) {
        const QColor up = Theme::ink(Theme::Tone::Up, dark);
        p.setPen(Qt::NoPen);
        p.setBrush(Theme::tint(Theme::Tone::Up, dark));
        p.drawRoundedRect(at.tag, at.tag.height() / 2, at.tag.height() / 2);
        p.setPen(up);
        p.setFont(Theme::font(0.8, QFont::DemiBold));
        p.drawText(at.tag, Qt::AlignCenter, m_tag);
    }
    p.setPen(s.text2);
    p.setFont(Theme::font(0.92));
    p.drawText(at.text, Qt::AlignLeft | Qt::AlignTop | Qt::TextWordWrap, m_text);

    if (isCheckable()) {
        const QRectF ring = at.mark.adjusted(1, 1, -1, -1);
        if (chosen) {
            p.setPen(Qt::NoPen);
            p.setBrush(lit);
            p.drawEllipse(ring);
            const int glyph = 12;
            p.drawPixmap(QPointF(ring.center().x() - glyph / 2.0, ring.center().y() - glyph / 2.0),
                         Icons::pixmap(Icons::Name::Check, Qt::white, glyph, devicePixelRatioF()));
        } else {
            p.setBrush(Qt::NoBrush);
            p.setPen(QPen(s.text3, 1.4));
            p.drawEllipse(ring);
        }
    } else if (!m_upright) {
        p.drawPixmap(at.mark.topLeft() + QPointF(3, 3),
                     Icons::pixmap(Icons::Name::Chevron, s.text3, 14, devicePixelRatioF()));
    }
}

// ---- OptionGroup

Ui::OptionGroup::OptionGroup(QObject *parent) : QObject(parent) {}

void Ui::OptionGroup::add(OptionCard *card)
{
    const int index = int(m_cards.size());
    card->setCheckable(true);
    card->setAutoExclusive(false);
    m_cards.append(card);
    card->installEventFilter(this);
    connect(card, &QAbstractButton::toggled, this, [this, index](bool on) {
        if (!on)
            return;
        for (int i = 0; i < m_cards.size(); ++i) {
            if (i != index)
                m_cards[i]->setChecked(false);
        }
        emit currentChanged(index);
    });
}

int Ui::OptionGroup::current() const
{
    for (int i = 0; i < m_cards.size(); ++i) {
        if (m_cards[i]->isChecked())
            return i;
    }
    return -1;
}

void Ui::OptionGroup::setCurrent(int index)
{
    if (OptionCard *c = m_cards.value(index))
        c->setChecked(true);
}

// the arrows move the choice, as in any group of radio buttons
bool Ui::OptionGroup::eventFilter(QObject *watched, QEvent *event)
{
    if (event->type() == QEvent::KeyPress) {
        const int key = static_cast<QKeyEvent *>(event)->key();
        const int at = int(m_cards.indexOf(static_cast<OptionCard *>(watched)));
        const bool forward = key == Qt::Key_Down || key == Qt::Key_Right;
        const bool backward = key == Qt::Key_Up || key == Qt::Key_Left;
        const int step = forward ? 1 : backward ? -1 : 0;
        if (at >= 0 && step != 0) {
            const int next = int((at + step + m_cards.size()) % m_cards.size());
            m_cards[next]->setChecked(true);
            m_cards[next]->setFocus(Qt::TabFocusReason);
            return true;
        }
    }
    return QObject::eventFilter(watched, event);
}

// ---- Steps

Ui::Steps::Steps(int count, QWidget *parent) : QWidget(parent), m_count(count)
{
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
}

void Ui::Steps::setCurrent(int index)
{
    m_current = index;
    setAccessibleName(tr("Step %1 of %2").arg(index + 1).arg(m_count));
    update();
}

QSize Ui::Steps::sizeHint() const
{
    return {m_count * 6 + (m_count - 1) * 6 + 14, 6};
}

void Ui::Steps::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const Theme::Surfaces &s = Theme::surfaces(Theme::isDark(this));
    p.setPen(Qt::NoPen);
    qreal x = 0;
    for (int i = 0; i < m_count; ++i) {
        // the one being answered is a longer dash
        const qreal w = i == m_current ? 20 : 6;
        p.setBrush(i == m_current ? accent(this) : i < m_current ? withAlpha(accent(this), 0.45) : s.line);
        p.drawRoundedRect(QRectF(x, 0, w, 6), 3, 3);
        x += w + 6;
    }
}

// ---- CodeBlock

Ui::CodeBlock::CodeBlock(QWidget *parent) : QWidget(parent)
{
    m_text = new Text;
    m_text->setFont(Theme::mono(0.95));
    m_text->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_text->setWordWrap(true);
    m_copy = new IconButton(Icons::Name::Copy, tr("Copy"));
    m_copy->setAccessibleName(tr("Copy"));
    connect(m_copy, &QAbstractButton::clicked, this, [this] {
        QGuiApplication::clipboard()->setText(m_text->text());
        m_copy->setToolTip(tr("Copied"));
        QTimer::singleShot(1500, m_copy, [this] { m_copy->setToolTip(tr("Copy")); });
    });
    auto *layout = new QHBoxLayout(this);
    layout->setContentsMargins(12, 8, 6, 8);
    layout->setSpacing(8);
    layout->addWidget(m_text, 1);
    layout->addWidget(m_copy, 0, Qt::AlignTop);
}

void Ui::CodeBlock::setText(const QString &text)
{
    m_text->setText(text);
}

QString Ui::CodeBlock::text() const
{
    return m_text->text();
}

void Ui::CodeBlock::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const Theme::Surfaces &s = Theme::surfaces(Theme::isDark(this));
    p.setPen(QPen(s.line, 1));
    p.setBrush(s.sunken);
    p.drawRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5), 8, 8);
}
