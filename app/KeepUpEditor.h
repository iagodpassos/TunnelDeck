#pragma once

#include <QJsonObject>
#include <QList>
#include <QWidget>

class QAbstractButton;
class QTimeEdit;
namespace Ui {
class Switch;
class Text;
} // namespace Ui

// The hours a connection is kept up in, as its profile's "keep_up".
class KeepUpEditor : public QWidget
{
    Q_OBJECT

public:
    explicit KeepUpEditor(QWidget *parent = nullptr);

    // as profiles.json has it; empty for none
    void setValue(const QJsonObject &keepUp);
    // empty while it is off
    QJsonObject value() const;

    // for the tests
    Ui::Switch *onSwitch() const { return m_on; }
    QTimeEdit *fromEdit() const { return m_from; }
    QTimeEdit *toEdit() const { return m_to; }
    // 1 is Monday
    QAbstractButton *dayButton(int day) const { return m_days.value(day - 1); }
    Ui::Switch *atStartSwitch() const { return m_atStart; }

signals:
    void changed();

private:
    void refresh();

    Ui::Switch *m_on;
    QTimeEdit *m_from;
    QTimeEdit *m_to;
    // Monday first
    QList<QAbstractButton *> m_days;
    Ui::Switch *m_atStart;
    Ui::Text *m_span;
    QWidget *m_details;
};
