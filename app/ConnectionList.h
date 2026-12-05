#pragma once

#include "AppState.h"

#include <QListWidget>
#include <QStyledItemDelegate>

// The connections down the side of the main window, in groups: the primary,
// the rest, and what runs outside TunnelDeck.
//
// The state is read every second while something connects: the rows are
// updated in place, and the list is only made again when a connection comes
// or goes, so that the accessibility of macOS is not told of new cells each
// time.
class ConnectionList : public QListWidget
{
    Q_OBJECT

public:
    enum Role {
        KeyRole = Qt::UserRole + 1, // Describe::key(), empty for a heading
        IdRole,                     // the profile, if any
        BriefRole,
        ToneRole,
        InitialsRole,
        GhostRole, // what TunnelDeck only sees
        HeadingRole,
    };

    explicit ConnectionList(QWidget *parent = nullptr);

    // `now` in seconds since the epoch
    void setState(const AppState &state, qint64 now);
    void clearState();

    // the key of the selected connection, if any
    QString selectedKey() const;
    // false if there is no such connection
    bool select(const QString &key);
    // shows only the connections whose name has `text`
    void filter(const QString &text);

signals:
    void chosen(const QString &key);

private:
    QString m_filter;
};

class ConnectionDelegate : public QStyledItemDelegate
{
public:
    using QStyledItemDelegate::QStyledItemDelegate;

    void paint(QPainter *painter, const QStyleOptionViewItem &option, const QModelIndex &index) const override;
    QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const override;
};
