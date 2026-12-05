#include "ConnectionList.h"

#include "Describe.h"
#include "ui/Widgets.h"

#include <QPainter>

using namespace Qt::StringLiterals;

namespace {

// tells the entries apart, headings included, to see whether the list is
// still the same
constexpr int EntryRole = Qt::UserRole;

struct Entry
{
    QString heading; // or a connection
    const ConnectionRow *row = nullptr;
};

QString entryKey(const Entry &e)
{
    return e.row ? Describe::key(*e.row) : u"\x1e"_s + e.heading;
}

template <typename T>
void setIfChanged(QListWidgetItem *item, int role, const T &value)
{
    if (item->data(role) != QVariant::fromValue(value))
        item->setData(role, QVariant::fromValue(value));
}

} // namespace

ConnectionList::ConnectionList(QWidget *parent)
    : QListWidget(parent)
{
    setItemDelegate(new ConnectionDelegate(this));
    setFrameShape(QFrame::NoFrame);
    setMouseTracking(true);
    setSelectionMode(QAbstractItemView::SingleSelection);
    setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setAttribute(Qt::WA_MacShowFocusRect, false);
    setAccessibleName(tr("Connections"));
    // the side of the window shows through
    viewport()->setAutoFillBackground(false);
    setAutoFillBackground(false);
    QPalette clear = palette();
    clear.setColor(QPalette::Base, Qt::transparent);
    setPalette(clear);
    connect(this, &QListWidget::itemSelectionChanged, this, [this] {
        const QString key = selectedKey();
        if (!key.isEmpty())
            emit chosen(key);
    });
}

void ConnectionList::setState(const AppState &state, qint64 now)
{
    QList<Entry> entries;
    const auto group = [&entries](const QString &heading, const QList<const ConnectionRow *> &rows) {
        if (rows.isEmpty())
            return;
        entries.append(Entry{heading, nullptr});
        for (const ConnectionRow *r : rows)
            entries.append(Entry{{}, r});
    };
    QList<const ConnectionRow *> primary;
    QList<const ConnectionRow *> rest;
    QList<const ConnectionRow *> outside;
    for (const ConnectionRow &r : state.profiles)
        (r.primary ? primary : rest).append(&r);
    for (const ConnectionRow &r : state.unmatched)
        outside.append(&r);
    group(tr("Primary"), primary);
    group(tr("Connections"), rest);
    group(tr("Outside TunnelDeck"), outside);

    bool same = count() == entries.size();
    for (qsizetype i = 0; same && i < entries.size(); ++i)
        same = item(int(i))->data(EntryRole).toString() == entryKey(entries[i]);
    QString keep;
    if (!same) {
        keep = selectedKey();
        const QSignalBlocker blocker(this);
        clear();
        for (const Entry &e : std::as_const(entries)) {
            auto *item = new QListWidgetItem(this);
            item->setData(EntryRole, entryKey(e));
            if (!e.row) {
                item->setFlags(Qt::ItemIsEnabled);
                item->setData(HeadingRole, true);
                item->setText(e.heading);
            }
        }
    }
    for (qsizetype i = 0; i < entries.size(); ++i) {
        const ConnectionRow *row = entries[i].row;
        if (!row)
            continue;
        QListWidgetItem *it = item(int(i));
        const QString brief = Describe::brief(*row, now);
        const QString name = Describe::name(*row);
        if (it->text() != name)
            it->setText(name);
        setIfChanged(it, KeyRole, Describe::key(*row));
        setIfChanged(it, IdRole, row->id);
        setIfChanged(it, BriefRole, brief);
        setIfChanged(it, ToneRole, int(Describe::tone(*row)));
        setIfChanged(it, InitialsRole, Describe::initials(*row, state));
        setIfChanged(it, GhostRole, row->id.isEmpty());
        setIfChanged(it, int(Qt::AccessibleTextRole), tr("%1, %2", "connection, state").arg(name, brief));
        setIfChanged(it, int(Qt::ToolTipRole), Describe::status(*row));
    }
    if (!keep.isEmpty()) {
        // the same one, now that the rows know who they are
        const QSignalBlocker blocker(this);
        select(keep);
    }
    filter(m_filter);
}

void ConnectionList::clearState()
{
    clear();
}

QString ConnectionList::selectedKey() const
{
    const QList<QListWidgetItem *> items = selectedItems();
    return items.isEmpty() ? QString() : items.first()->data(KeyRole).toString();
}

bool ConnectionList::select(const QString &key)
{
    for (int i = 0; i < count(); ++i) {
        QListWidgetItem *it = item(i);
        if (!key.isEmpty() && it->data(KeyRole).toString() == key) {
            if (!it->isSelected()) {
                clearSelection();
                it->setSelected(true);
                setCurrentItem(it);
            }
            scrollToItem(it);
            return true;
        }
    }
    return false;
}

void ConnectionList::filter(const QString &text)
{
    m_filter = text.trimmed();
    QListWidgetItem *heading = nullptr;
    bool any = false;
    const auto closeGroup = [&] {
        if (heading)
            heading->setHidden(!any);
    };
    for (int i = 0; i < count(); ++i) {
        QListWidgetItem *it = item(i);
        if (it->data(HeadingRole).toBool()) {
            closeGroup();
            heading = it;
            any = false;
            continue;
        }
        const bool shown = m_filter.isEmpty() || it->text().contains(m_filter, Qt::CaseInsensitive);
        it->setHidden(!shown);
        any |= shown;
    }
    closeGroup();
}

void ConnectionDelegate::paint(QPainter *p, const QStyleOptionViewItem &option, const QModelIndex &index) const
{
    p->save();
    p->setRenderHint(QPainter::Antialiasing);
    const bool dark = Theme::isDark(option.widget);
    const Theme::Surfaces &s = Theme::surfaces(dark);
    const QRect r = option.rect;

    if (index.data(ConnectionList::HeadingRole).toBool()) {
        QFont f = Theme::font(0.8, QFont::DemiBold);
        f.setLetterSpacing(QFont::PercentageSpacing, 106);
        p->setFont(f);
        p->setPen(s.text3);
        p->drawText(r.adjusted(18, 0, -8, -5), Qt::AlignLeft | Qt::AlignBottom, index.data().toString().toUpper());
        p->restore();
        return;
    }

    const QRectF box = QRectF(r).adjusted(8, 2, -8, -2);
    if (option.state & QStyle::State_Selected) {
        QColor sel = Ui::accent(option.widget);
        sel.setAlphaF(dark ? 0.30f : 0.16f);
        p->setPen(Qt::NoPen);
        p->setBrush(sel);
        p->drawRoundedRect(box, 8, 8);
    } else if (option.state & QStyle::State_MouseOver) {
        p->setPen(Qt::NoPen);
        p->setBrush(s.hover);
        p->drawRoundedRect(box, 8, 8);
    }

    const auto tone = Theme::Tone(index.data(ConnectionList::ToneRole).toInt());
    const qreal avatar = 28;
    const QRectF face(box.left() + 9, box.center().y() - avatar / 2, avatar, avatar);
    Ui::paintAvatar(*p, face, index.data(ConnectionList::InitialsRole).toString(),
                    index.data(ConnectionList::KeyRole).toString(), index.data(ConnectionList::GhostRole).toBool(),
                    dark);

    const qreal left = face.right() + 10;
    const qreal right = box.right() - 26;
    const QFont nameFont = Theme::font(1.0, QFont::DemiBold);
    const QFont briefFont = Theme::font(0.88);
    const QFontMetricsF nameMetrics(nameFont);
    const QFontMetricsF briefMetrics(briefFont);
    const qreal block = nameMetrics.height() + briefMetrics.height();
    const qreal top = box.center().y() - block / 2;
    p->setFont(nameFont);
    p->setPen(s.text);
    p->drawText(QRectF(left, top, right - left, nameMetrics.height()), Qt::AlignLeft | Qt::AlignVCenter,
                nameMetrics.elidedText(index.data().toString(), Qt::ElideRight, right - left));
    p->setFont(briefFont);
    p->setPen(tone == Theme::Tone::Idle ? s.text3 : Theme::ink(tone, dark));
    p->drawText(QRectF(left, top + nameMetrics.height(), right - left, briefMetrics.height()),
                Qt::AlignLeft | Qt::AlignVCenter,
                briefMetrics.elidedText(index.data(ConnectionList::BriefRole).toString(), Qt::ElideRight, right - left));

    const QPointF dot(box.right() - 13, box.center().y());
    const QColor color = Theme::fill(tone, dark);
    if (tone == Theme::Tone::Idle) {
        p->setPen(QPen(color, 1.5));
        p->setBrush(Qt::NoBrush);
        p->drawEllipse(dot, 3.3, 3.3);
    } else {
        p->setPen(Qt::NoPen);
        p->setBrush(color);
        p->drawEllipse(dot, 4, 4);
    }
    p->restore();
}

QSize ConnectionDelegate::sizeHint(const QStyleOptionViewItem &, const QModelIndex &index) const
{
    if (index.data(ConnectionList::HeadingRole).toBool())
        return {200, index.row() == 0 ? 26 : 34};
    const qreal text = QFontMetricsF(Theme::font(1.0, QFont::DemiBold)).height()
        + QFontMetricsF(Theme::font(0.88)).height();
    return {200, qMax(48, qRound(text + 18))};
}
